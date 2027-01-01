use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ryeos_app::launch_metadata::{ResumeContext, RuntimeLaunchMetadata};
use ryeos_app::runtime_db::{
    DedicatedCandidateDisposition, NewCredentialProfile, NewDedicatedSession,
    NewDedicatedSessionCommand, ProcessResourceReservationRecord, WorkerProcessRecord,
    WorkerProcessState, WorkspaceBinding, WorkspaceState,
};
use ryeos_app::state::AppState;
use ryeos_app::state_store::{
    FinalizeThreadRecord, InProcessHandlerControl, NewEventRecord, NewThreadRecord,
};
use ryeos_engine::contracts::{
    EffectivePrincipal, ExecutionHints, NativeResumeSpec, Principal, ProjectContext,
};

#[cfg(target_os = "linux")]
#[tokio::test]
async fn unattached_scope_recovery_settles_only_an_ended_host_lifetime() {
    let (_tmp, _state_owner, state) = build_test_state();
    // Reuse the state owner. Opening a second RuntimeDb here would wait on
    // the exclusive namespace lock deliberately retained by the first one.
    let db = &state.state_store;
    let current =
        serde_json::to_value(lillux::ProcessHostLifetime::capture_current().unwrap()).unwrap();
    for (suffix, boot) in [
        ("ended", "00000000-0000-4000-8000-000000000000"),
        ("current", current["backend"]["boot_id"].as_str().unwrap()),
    ] {
        let placement = format!("T-{suffix}");
        let worker = format!("worker-{suffix}");
        let profile = format!("profile-{suffix}");
        db.create_credential_profile(NewCredentialProfile {
            activation: ryeos_app::runtime_db::CredentialActivation::Ceremony,
            profile_id: &profile,
            owner_principal: "fp:test",
            owner_identity:
                &"pid:v1:0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e"
                    .parse()
                    .unwrap(),
            home_id: &format!("home-{suffix}"),
        })
        .unwrap();
        let generation = db
            .acquire_credential_profile(&profile, "fp:test", &worker)
            .unwrap();
        db.admit_dedicated_session(NewDedicatedSession {
            placement_thread_id: &placement,
            chain_root_id: &placement,
            owner_principal: "fp:test",
            admitted_capsule_hash: &"a".repeat(64),
            workspace_id: &format!("W-{suffix}"),
            candidate_required: false,
            candidate_disposition: DedicatedCandidateDisposition::OwnerDecision,
            credential_profile_id: &profile,
            credential_generation: generation,
            credential_lock_owner: &worker,
        })
        .unwrap();
        // Persistent journal fixture only. Neither these paths nor these
        // directory identities name live authority. The current-boot branch
        // must retain uncertainty when it cannot recover the exact scope.
        let planned = serde_json::json!({
            "version": 3, "control_timeout": {"secs": 1, "nanos": 0},
            "configuration": {"version": 3, "backend": {
                "implementation": "linux_cgroup_v2", "parent": "/fixture/delegation"
            }},
            "backend": {"implementation": "linux_cgroup_v2", "boot_id": boot,
                "cgroup_enclosure": current["backend"]["cgroup_enclosure"],
                "parent": {"filesystem": {"device": 1}, "inode": 2}, "name": worker}
        });
        let allocation = serde_json::from_value(planned.clone()).unwrap();
        let mut bound = planned;
        bound["version"] = 5.into();
        bound["backend"]["directory"] =
            serde_json::json!({"filesystem": {"device": 1}, "inode": 3});
        let recovery = serde_json::from_value(bound).unwrap();
        let retained = ryeos_app::runtime_db::DedicatedWorkerScopeReservation {
            worker_instance_id: worker.clone(),
            boot_epoch: 1,
            daemon_generation_id: "former-daemon".to_owned(),
            allocation,
            recovery: Some(recovery),
        };
        let raw = lillux::canonical_json(&serde_json::to_value(retained).unwrap()).unwrap();
        state
            .state_store
            .with_runtime_sql_for_test(|connection| {
                Ok(connection.execute(
                    "UPDATE dedicated_session SET worker_scope=?1 WHERE placement_thread_id=?2",
                    rusqlite::params![raw, placement],
                )?)
            })
            .unwrap();
    }
    let host_lifetime = lillux::canonical_json(&current).unwrap();
    state
        .state_store
        .with_runtime_sql_for_test(|connection| {
            Ok(connection.execute(
                "UPDATE execution_lifetime_fence SET host_lifetime=?1 WHERE singleton=1",
                [host_lifetime],
            )?)
        })
        .unwrap();
    super::reconcile::reconcile_dedicated_worker_startup(&state)
        .await
        .unwrap();
    super::reconcile::reconcile_dedicated_worker_startup(&state)
        .await
        .unwrap();
    // The ended session settled, but the current and undecided holdings are
    // unsettled evidence of a launcher that may still exist: the fence keeps
    // the current lifetime until the last of them settles. It is never
    // cleared by the ended case's settlement.
    assert_eq!(execution_lifetime_fence(db), Some(current.clone()));
    let ended = db.dedicated_session("T-ended").unwrap().unwrap();
    assert_eq!(ended.state, "terminal");
    assert!(ended.worker_instance_id.is_none());
    assert!(
        db.credential_profile("profile-ended")
            .unwrap()
            .unwrap()
            .lock_owner
            .is_none()
    );
    let retained = db.dedicated_session("T-current").unwrap().unwrap();
    assert_eq!(retained.state, "outcome_unknown");
    assert_eq!(
        retained.worker_instance_id.as_deref(),
        Some("worker-current")
    );
    assert_eq!(
        db.credential_profile("profile-current")
            .unwrap()
            .unwrap()
            .lock_owner
            .as_deref(),
        Some("worker-current")
    );
    assert!(
        db.dedicated_worker_scope("T-current", "worker-current", 1)
            .unwrap()
            .unwrap()
            .recovery
            .is_some()
    );
}

/// The execution lifetime fence as the runtime store holds it.
#[cfg(target_os = "linux")]
fn execution_lifetime_fence(db: &ryeos_app::state_store::StateStore) -> Option<serde_json::Value> {
    db.with_runtime_sql_for_test(|connection| {
        let raw: Option<String> = connection.query_row(
            "SELECT host_lifetime FROM execution_lifetime_fence WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        Ok(raw.map(|raw| serde_json::from_str(&raw).unwrap()))
    })
    .unwrap()
}

/// Four unattached trusted-process-group sessions at boot: a holding from an
/// ended lifetime settles with its lock released; a holding from the current
/// lifetime, no holding at all, and a holding whose lifetime cannot be decided
/// all stay quarantined with the lock held, and the daemon still starts.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn unattached_trusted_holding_recovery_settles_only_an_ended_host_lifetime() {
    let (_tmp, _state_owner, state) = build_test_state();
    let db = &state.state_store;
    let (capsule_hash, _, _) = store_structured_session_capsule(&state);
    let current =
        serde_json::to_value(lillux::ProcessHostLifetime::capture_current().unwrap()).unwrap();
    for suffix in ["ended", "current", "absent", "undecided"] {
        let placement = format!("T-{suffix}");
        let worker = format!("worker-{suffix}");
        let profile = format!("profile-{suffix}");
        db.create_credential_profile(NewCredentialProfile {
            profile_id: &profile,
            owner_principal: "fp:test",
            owner_identity:
                &"pid:v1:0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e"
                    .parse()
                    .unwrap(),
            home_id: &format!("home-{suffix}"),
            activation: ryeos_app::runtime_db::CredentialActivation::Ceremony,
        })
        .unwrap();
        let generation = db
            .acquire_credential_profile(&profile, "fp:test", &worker)
            .unwrap();
        db.admit_dedicated_session(NewDedicatedSession {
            placement_thread_id: &placement,
            chain_root_id: &placement,
            owner_principal: "fp:test",
            admitted_capsule_hash: &capsule_hash,
            workspace_id: &format!("W-{suffix}"),
            candidate_required: false,
            candidate_disposition: DedicatedCandidateDisposition::OwnerDecision,
            credential_profile_id: &profile,
            credential_generation: generation,
            credential_lock_owner: &worker,
        })
        .unwrap();
        if suffix == "absent" {
            continue;
        }
        let mut lifetime = current.clone();
        match suffix {
            "ended" => {
                lifetime["backend"]["boot_id"] = "00000000-0000-4000-8000-000000000000".into();
            }
            "undecided" => lifetime["version"] = 0.into(),
            _ => {}
        }
        let holding = ryeos_app::runtime_db::DedicatedWorkerTrustedHolding {
            worker_instance_id: worker.clone(),
            boot_epoch: 1,
            daemon_generation_id: "former-daemon".to_owned(),
            host_lifetime: serde_json::from_value(lifetime).unwrap(),
        };
        let raw = lillux::canonical_json(&serde_json::to_value(holding).unwrap()).unwrap();
        db.with_runtime_sql_for_test(|connection| {
            Ok(connection.execute(
                "UPDATE dedicated_session SET worker_trusted_holding=?1 WHERE placement_thread_id=?2",
                rusqlite::params![raw, placement],
            )?)
        })
        .unwrap();
    }
    let host_lifetime = lillux::canonical_json(&current).unwrap();
    db.with_runtime_sql_for_test(|connection| {
        Ok(connection.execute(
            "UPDATE execution_lifetime_fence SET host_lifetime=?1 WHERE singleton=1",
            [host_lifetime],
        )?)
    })
    .unwrap();
    super::reconcile::reconcile_dedicated_worker_startup(&state)
        .await
        .unwrap();
    super::reconcile::reconcile_dedicated_worker_startup(&state)
        .await
        .unwrap();
    let ended = db.dedicated_session("T-ended").unwrap().unwrap();
    assert_eq!(ended.state, "terminal");
    assert!(ended.worker_instance_id.is_none());
    assert!(
        db.credential_profile("profile-ended")
            .unwrap()
            .unwrap()
            .lock_owner
            .is_none()
    );
    for suffix in ["current", "absent", "undecided"] {
        let retained = db
            .dedicated_session(&format!("T-{suffix}"))
            .unwrap()
            .unwrap();
        assert_eq!(retained.state, "outcome_unknown", "{suffix}");
        assert_eq!(
            retained.worker_instance_id.as_deref(),
            Some(format!("worker-{suffix}").as_str())
        );
        assert_eq!(
            db.credential_profile(&format!("profile-{suffix}"))
                .unwrap()
                .unwrap()
                .lock_owner
                .as_deref(),
            Some(format!("worker-{suffix}").as_str()),
            "{suffix}"
        );
    }
    assert!(
        db.dedicated_worker_trusted_holding("T-current", "worker-current", 1)
            .unwrap()
            .is_some()
    );

    // The operator's terminate applies the same proof: it settles the ended
    // case's twin and refuses the others, saying what is true.
    for suffix in ["current", "absent", "undecided"] {
        let refusal = ryeos_app::dedicated_session_service::terminate_session(
            &state,
            &format!("T-{suffix}"),
            "cancelled",
            None,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            refusal.contains("never recorded") && refusal.contains("unproved")
                || refusal.contains("cannot be proved"),
            "{suffix}: {refusal}"
        );
        assert_eq!(
            db.dedicated_session(&format!("T-{suffix}"))
                .unwrap()
                .unwrap()
                .state,
            "outcome_unknown",
            "{suffix}"
        );
    }
    let boot_ended = "00000000-0000-4000-8000-000000000000";
    let mut lifetime = current.clone();
    lifetime["backend"]["boot_id"] = boot_ended.into();
    let holding = ryeos_app::runtime_db::DedicatedWorkerTrustedHolding {
        worker_instance_id: "worker-current".to_owned(),
        boot_epoch: 1,
        daemon_generation_id: "former-daemon".to_owned(),
        host_lifetime: serde_json::from_value(lifetime).unwrap(),
    };
    let raw = lillux::canonical_json(&serde_json::to_value(holding).unwrap()).unwrap();
    db.with_runtime_sql_for_test(|connection| {
        Ok(connection.execute(
            "UPDATE dedicated_session SET worker_trusted_holding=?1 WHERE placement_thread_id='T-current'",
            [raw],
        )?)
    })
    .unwrap();
    ryeos_app::dedicated_session_service::terminate_session(&state, "T-current", "cancelled", None)
        .await
        .unwrap();
    let settled = db.dedicated_session("T-current").unwrap().unwrap();
    assert_eq!(settled.state, "terminal");
    // The undecided holding is still unsettled, so settling T-current does
    // not clear the fence.
    assert_eq!(execution_lifetime_fence(db), Some(current.clone()));
    assert!(
        db.credential_profile("profile-current")
            .unwrap()
            .unwrap()
            .lock_owner
            .is_none()
    );
}

/// The periodic pass settles a predecessor session that startup left
/// quarantined, by the same generation-gated proof, and is idempotent: a
/// session of the running generation is never touched, and a second pass
/// settles nothing.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn periodic_pass_settles_a_predecessor_trusted_holding_session_once() {
    let (_tmp, _state_owner, state) = build_test_state();
    let db = &state.state_store;
    let (capsule_hash, _, _) = store_structured_session_capsule(&state);
    let current =
        serde_json::to_value(lillux::ProcessHostLifetime::capture_current().unwrap()).unwrap();
    for (suffix, former) in [("ended", true), ("running", false)] {
        let placement = format!("T-{suffix}");
        let worker = format!("worker-{suffix}");
        let profile = format!("profile-{suffix}");
        db.create_credential_profile(NewCredentialProfile {
            profile_id: &profile,
            owner_principal: "fp:test",
            owner_identity:
                &"pid:v1:0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e"
                    .parse()
                    .unwrap(),
            home_id: &format!("home-{suffix}"),
            activation: ryeos_app::runtime_db::CredentialActivation::Ceremony,
        })
        .unwrap();
        let generation = db
            .acquire_credential_profile(&profile, "fp:test", &worker)
            .unwrap();
        db.admit_dedicated_session(NewDedicatedSession {
            placement_thread_id: &placement,
            chain_root_id: &placement,
            owner_principal: "fp:test",
            admitted_capsule_hash: &capsule_hash,
            workspace_id: &format!("W-{suffix}"),
            candidate_required: false,
            candidate_disposition: DedicatedCandidateDisposition::OwnerDecision,
            credential_profile_id: &profile,
            credential_generation: generation,
            credential_lock_owner: &worker,
        })
        .unwrap();
        let mut lifetime = current.clone();
        lifetime["backend"]["boot_id"] = "00000000-0000-4000-8000-000000000000".into();
        let holding = ryeos_app::runtime_db::DedicatedWorkerTrustedHolding {
            worker_instance_id: worker.clone(),
            boot_epoch: 1,
            daemon_generation_id: if former {
                "former-daemon".to_owned()
            } else {
                ryeos_app::runtime_db::daemon_generation_id().to_owned()
            },
            host_lifetime: serde_json::from_value(lifetime).unwrap(),
        };
        let raw = lillux::canonical_json(&serde_json::to_value(holding).unwrap()).unwrap();
        db.with_runtime_sql_for_test(|connection| {
            Ok(connection.execute(
                "UPDATE dedicated_session SET worker_trusted_holding=?1 WHERE placement_thread_id=?2",
                rusqlite::params![raw, placement],
            )?)
        })
        .unwrap();
    }
    assert!(
        super::reconcile::settle_predecessor_sessions_after_external_settlement(&state).unwrap()
    );
    let ended = db.dedicated_session("T-ended").unwrap().unwrap();
    assert_eq!(ended.state, "terminal");
    assert!(ended.worker_instance_id.is_none());
    assert!(
        db.credential_profile("profile-ended")
            .unwrap()
            .unwrap()
            .lock_owner
            .is_none()
    );
    let running = db.dedicated_session("T-running").unwrap().unwrap();
    assert_eq!(running.state, "admitted");
    assert_eq!(
        running.worker_instance_id.as_deref(),
        Some("worker-running")
    );
    assert!(
        !super::reconcile::settle_predecessor_sessions_after_external_settlement(&state).unwrap()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn precontact_resource_scope_recovery_discards_without_relaunch() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let planned = serde_json::json!({
        "version": 3,
        "control_timeout": {"secs": 1, "nanos": 0},
        "configuration": {"version": 3, "backend": {
            "implementation": "linux_cgroup_v2", "parent": "/fixture/delegation"
        }},
        "backend": {"implementation": "linux_cgroup_v2",
            "boot_id": "00000000-0000-4000-8000-000000000000",
            "parent": {"filesystem": {"device": 1}, "inode": 2},
            "name": "resource-startup-fixture"}
    });
    let reservation = ProcessResourceReservationRecord {
        owner_kind: "thread".to_owned(),
        owner_coordinate: "T-resource-precontact".to_owned(),
        daemon_generation_id: ryeos_app::runtime_db::daemon_generation_id().to_owned(),
        selections: vec![ryeos_engine::contracts::ExecutionResourceSelection {
            stable_id: "accelerator-precontact".to_owned(),
            class: "accelerator".to_owned(),
            matched_facts: BTreeMap::new(),
            observation_contract_digest: "1".repeat(64),
            device_binding_digest: "2".repeat(64),
            access: ryeos_engine::contracts::ExecutionResourceAccess::DeploymentVisible,
            enforcement: ryeos_engine::contracts::ExecutionResourceEnforcement::DeploymentVisible,
            character_devices: Vec::new(),
        }],
        allocation_limit: 1,
        runtime_custody: None,
        launch_authority:
            ryeos_app::runtime_db::ProcessResourceLaunchAuthority::LocalProcessScope {
                allocation: serde_json::from_value(planned).unwrap(),
                recovery: None,
            },
    };
    state
        .state_store
        .reserve_process_resource_launch(&reservation)
        .unwrap();
    assert_eq!(
        state.state_store.process_resource_reservations().unwrap(),
        vec![reservation]
    );

    super::reconcile::reconcile_process_resource_reservations(&state).unwrap();
    assert!(
        state
            .state_store
            .process_resource_reservations()
            .unwrap()
            .is_empty()
    );
    super::reconcile::reconcile_process_resource_reservations(&state).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn unattached_resource_owner_startup_releases_hold_and_fences_without_relaunch() {
    let (tmpdir, _state_owner, mut state) = build_test_state();
    let accounting_owner = ryeos_app::test_support::TestAccountingDb::open(
        &tmpdir.path().join("unattached-resource-accounting"),
    )
    .unwrap();
    let accounting = accounting_owner.shared();
    let execution_budget_id = "exec-unattached-resource";
    let root_chain_id = "T-unattached-resource";
    let now = lillux::time::timestamp_millis();
    accounting
        .create_execution_account_prepared(
            execution_budget_id,
            root_chain_id,
            Some(ryeos_accounting::UsdNanos::parse_canonical("1").unwrap()),
        )
        .unwrap();
    accounting
        .activate_account(execution_budget_id, "execution", execution_budget_id)
        .unwrap();
    accounting.startup_verify().unwrap();

    // This exact stale process occurrence crossed financial reservation but
    // crashed before any RuntimeDb owner attachment. Startup may only prove it
    // dead, release the unissued hold, and fence its gate; it cannot relaunch.
    let local_scope = serde_json::from_value(serde_json::json!({
        "version": 5,
        "control_timeout": {"secs": 1, "nanos": 0},
        "configuration": {"version": 3, "backend": {
            "implementation": "linux_cgroup_v2", "parent": "/fixture/delegation"
        }},
        "backend": {"implementation": "linux_cgroup_v2",
            "boot_id": "00000000-0000-4000-8000-000000000000",
            "parent": {"filesystem": {"device": 1}, "inode": 2},
            "name": "unattached-resource-fixture",
            "directory": {"filesystem": {"device": 1}, "inode": 3}}
    }))
    .unwrap();
    let process_identity = ryeos_app::process::ExecutionProcessIdentity {
        schema_version: ryeos_app::process::PROCESS_IDENTITY_SCHEMA_VERSION,
        process_scope: Some(local_scope),
        boot_id: "00000000-0000-4000-8000-000000000000".to_owned(),
        target_pid: 999_990,
        target_start_time_ticks: 11,
        group_leader_pid: 999_990,
        group_leader_start_time_ticks: 11,
        pid_namespace: lillux::current_pid_namespace().unwrap(),
        resource_selections: Vec::new(),
        resource_settlement_authority: None,
        resource_operations: Vec::new(),
        resource_allocation_limit: None,
        resource_occupancy_start: None,
        resource_occupancy_limit: None,
        resource_cleanup_allowance_ms: None,
    };
    let owner_incarnation = process_identity.owner_incarnation_digest().unwrap();
    let owner_gate_id = accounting
        .open_resource_owner_accounting_gate(
            &process_identity,
            execution_budget_id,
            None,
            root_chain_id,
            root_chain_id,
            now,
        )
        .unwrap();
    let meter = ryeos_accounting::ResourceMeterContract {
        version: ryeos_accounting::RESOURCE_METER_CONTRACT_VERSION,
        kind: ryeos_accounting::ResourceMeterKind::OccupancyDuration,
        clock_contract_digest: ryeos_accounting::HexDigest::new(
            lillux::time::occupancy_now().unwrap().contract_digest,
        )
        .unwrap(),
        contract_digest: ryeos_accounting::HexDigest::new("0".repeat(64)).unwrap(),
    }
    .sealed()
    .unwrap();
    let tariff = ryeos_accounting::ResourceTariffDocument {
        version: ryeos_accounting::RESOURCE_TARIFF_VERSION,
        unit: "usd".to_string(),
        pricing_generation: "unattached-recovery-v1".to_owned(),
        charge_class: ryeos_accounting::ResourceChargeClass::InternalAllocation,
        rate_per_million_milliseconds: ryeos_accounting::UsdNanos::parse_canonical("1").unwrap(),
        billing_quantum_milliseconds: 1_000,
        minimum_billable_milliseconds: 1_000,
        expires_at_ms: None,
    };
    let maximum_occupancy_milliseconds = 60_000;
    let authority = ryeos_accounting::ResourceAccountingAuthority {
        version: ryeos_accounting::RESOURCE_ACCOUNTING_AUTHORITY_VERSION,
        authority_digest: ryeos_accounting::HexDigest::new("0".repeat(64)).unwrap(),
        stable_resource_id: "accelerator-unattached-fixture".to_owned(),
        resource_class: "accelerator".to_owned(),
        observation_contract_digest: ryeos_accounting::HexDigest::new("1".repeat(64)).unwrap(),
        meter,
        spend: ryeos_accounting::ResourceSpendAuthority::Bounded {
            maximum_occupancy_milliseconds,
            maximum: tariff
                .charge_for_nanoseconds(maximum_occupancy_milliseconds * 1_000_000)
                .unwrap(),
        },
        tariff,
    }
    .sealed()
    .unwrap();
    let request_digest = ryeos_accounting::HexDigest::of_canonical_json(&serde_json::json!({
        "fixture": "unattached-resource-owner-startup",
    }))
    .unwrap();
    let operation_id = ryeos_accounting::HexDigest::of_canonical_json(&serde_json::json!({
        "kind": "unattached-resource-owner-startup",
        "request_digest": request_digest,
    }))
    .unwrap();
    accounting
        .reserve_resource_operation(ryeos_app::accounting_db::ReserveResourceOperationArgs {
            owner_gate_id: owner_gate_id.as_str(),
            operation_id: operation_id.as_str(),
            request_digest: request_digest.as_str(),
            execution_budget_id,
            directive_budget_id: None,
            root_chain_id,
            audit_chain_root_id: root_chain_id,
            thread_id: root_chain_id,
            launch_generation: "unattached-generation",
            owner_incarnation: &owner_incarnation,
            authority: &authority,
            now_ms: now,
        })
        .unwrap();
    assert!(
        accounting
            .resource_owner_gate_eligible(owner_gate_id.as_str(), &owner_incarnation, now + 1)
            .unwrap()
    );
    assert!(
        !accounting.account_snapshot(execution_budget_id).unwrap()[0]
            .held
            .is_zero()
    );
    state.accounting = Some(accounting.clone());

    super::reconcile::reconcile_process_resource_owners(&state).unwrap();
    assert!(
        state
            .state_store
            .process_resource_owners()
            .unwrap()
            .is_empty()
    );
    assert!(
        accounting
            .open_resource_owner_recoveries()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        accounting
            .resource_operation_state(operation_id.as_str())
            .unwrap(),
        ryeos_accounting::ResourceBudgetState::ReleasedUnissued
    );
    assert!(
        !accounting
            .resource_owner_gate_eligible(owner_gate_id.as_str(), &owner_incarnation, now + 2)
            .unwrap()
    );
    assert_eq!(
        accounting.account_snapshot(execution_budget_id).unwrap()[0].held,
        ryeos_accounting::UsdNanos::ZERO
    );

    super::reconcile::reconcile_process_resource_owners(&state).unwrap();
    assert_eq!(
        accounting
            .resource_operation_state(operation_id.as_str())
            .unwrap(),
        ryeos_accounting::ResourceBudgetState::ReleasedUnissued
    );
    assert_eq!(
        accounting.account_snapshot(execution_budget_id).unwrap()[0].held,
        ryeos_accounting::UsdNanos::ZERO
    );
    // The ledger closes into the census after every alias is gone.
    drop(state);
    drop(accounting);
    accounting_owner.close().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn unattached_resource_owner_without_settlement_authority_remains_quarantined() {
    let (tmpdir, _state_owner, mut state) = build_test_state();
    let accounting_owner = ryeos_app::test_support::TestAccountingDb::open(
        &tmpdir.path().join("unknown-resource-accounting"),
    )
    .unwrap();
    let accounting = accounting_owner.shared();
    let budget = "exec-unknown-resource";
    let root = "T-unknown-resource";
    accounting
        .create_execution_account_prepared(
            budget,
            root,
            Some(ryeos_accounting::UsdNanos::parse_canonical("1").unwrap()),
        )
        .unwrap();
    accounting
        .activate_account(budget, "execution", budget)
        .unwrap();
    accounting.startup_verify().unwrap();
    let identity = ryeos_app::process::ExecutionProcessIdentity {
        schema_version: ryeos_app::process::PROCESS_IDENTITY_SCHEMA_VERSION,
        boot_id: "00000000-0000-4000-8000-000000000000".to_owned(),
        target_pid: 999_990,
        target_start_time_ticks: 11,
        group_leader_pid: 999_990,
        group_leader_start_time_ticks: 11,
        pid_namespace: lillux::current_pid_namespace().unwrap(),
        process_scope: None,
        resource_selections: Vec::new(),
        resource_settlement_authority: None,
        resource_operations: Vec::new(),
        resource_allocation_limit: None,
        resource_occupancy_start: None,
        resource_occupancy_limit: None,
        resource_cleanup_allowance_ms: None,
    };
    let incarnation = identity.owner_incarnation_digest().unwrap();
    let now = lillux::time::timestamp_millis();
    let gate = accounting
        .open_resource_owner_accounting_gate(&identity, budget, None, root, root, now)
        .unwrap();
    state.accounting = Some(accounting.clone());
    assert!(super::reconcile::reconcile_process_resource_owners(&state).is_err());
    assert!(
        accounting
            .resource_owner_gate_eligible(gate.as_str(), &incarnation, now + 1)
            .unwrap()
    );
    assert_eq!(
        accounting.open_resource_owner_recoveries().unwrap().len(),
        1
    );
    // The ledger closes into the census after every alias is gone.
    drop(state);
    drop(accounting);
    accounting_owner.close().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn resource_owner_startup_reconciliation_retries_settlement_after_cleanup() {
    let (tmpdir, _state_owner, mut state) = build_test_state();
    let accounting_owner =
        ryeos_app::test_support::TestAccountingDb::open(&tmpdir.path().join("resource-accounting"))
            .unwrap();
    let accounting = accounting_owner.shared();
    let execution_budget_id = "exec-resource-recovery";
    let root_chain_id = "T-resource-recovery";
    let now = lillux::time::timestamp_millis();
    accounting
        .create_execution_account_prepared(
            execution_budget_id,
            root_chain_id,
            Some(ryeos_accounting::UsdNanos::parse_canonical("1").unwrap()),
        )
        .unwrap();
    accounting
        .activate_account(execution_budget_id, "execution", execution_budget_id)
        .unwrap();
    accounting.startup_verify().unwrap();

    let base_identity = ryeos_app::process::ExecutionProcessIdentity {
        schema_version: ryeos_app::process::PROCESS_IDENTITY_SCHEMA_VERSION,
        process_scope: None,
        boot_id: "00000000-0000-4000-8000-000000000000".to_owned(),
        target_pid: 999_991,
        target_start_time_ticks: 11,
        group_leader_pid: 999_991,
        group_leader_start_time_ticks: 11,
        pid_namespace: lillux::current_pid_namespace().unwrap(),
        resource_selections: Vec::new(),
        resource_settlement_authority: None,
        resource_operations: Vec::new(),
        resource_allocation_limit: None,
        resource_occupancy_start: None,
        resource_occupancy_limit: None,
        resource_cleanup_allowance_ms: None,
    };
    let owner_incarnation = base_identity.owner_incarnation_digest().unwrap();
    let owner_gate_id = accounting
        .open_resource_owner_accounting_gate(
            &base_identity,
            execution_budget_id,
            None,
            root_chain_id,
            root_chain_id,
            now,
        )
        .unwrap();

    let clock_contract_digest =
        ryeos_accounting::HexDigest::new(lillux::time::occupancy_now().unwrap().contract_digest)
            .unwrap();
    let meter = ryeos_accounting::ResourceMeterContract {
        version: ryeos_accounting::RESOURCE_METER_CONTRACT_VERSION,
        kind: ryeos_accounting::ResourceMeterKind::OccupancyDuration,
        clock_contract_digest: clock_contract_digest.clone(),
        contract_digest: ryeos_accounting::HexDigest::new("0".repeat(64)).unwrap(),
    }
    .sealed()
    .unwrap();
    let tariff = ryeos_accounting::ResourceTariffDocument {
        version: ryeos_accounting::RESOURCE_TARIFF_VERSION,
        unit: "usd".to_string(),
        pricing_generation: "recovery-fixture-v1".to_owned(),
        charge_class: ryeos_accounting::ResourceChargeClass::InternalAllocation,
        rate_per_million_milliseconds: ryeos_accounting::UsdNanos::parse_canonical("1").unwrap(),
        billing_quantum_milliseconds: 1_000,
        minimum_billable_milliseconds: 1_000,
        expires_at_ms: None,
    };
    let maximum_occupancy_milliseconds = 60_000;
    let maximum = tariff
        .charge_for_nanoseconds(maximum_occupancy_milliseconds * 1_000_000)
        .unwrap();
    let authority = ryeos_accounting::ResourceAccountingAuthority {
        version: ryeos_accounting::RESOURCE_ACCOUNTING_AUTHORITY_VERSION,
        authority_digest: ryeos_accounting::HexDigest::new("0".repeat(64)).unwrap(),
        stable_resource_id: "accelerator-recovery-fixture".to_owned(),
        resource_class: "accelerator".to_owned(),
        observation_contract_digest: ryeos_accounting::HexDigest::new("1".repeat(64)).unwrap(),
        meter,
        tariff,
        spend: ryeos_accounting::ResourceSpendAuthority::Bounded {
            maximum_occupancy_milliseconds,
            maximum,
        },
    }
    .sealed()
    .unwrap();
    let request_digest = ryeos_accounting::HexDigest::of_canonical_json(&serde_json::json!({
        "fixture": "resource-owner-startup-recovery",
    }))
    .unwrap();
    let operation_id = ryeos_accounting::HexDigest::of_canonical_json(&serde_json::json!({
        "kind": "resource-owner-startup-recovery",
        "request_digest": request_digest,
    }))
    .unwrap();
    accounting
        .reserve_resource_operation(ryeos_app::accounting_db::ReserveResourceOperationArgs {
            owner_gate_id: owner_gate_id.as_str(),
            operation_id: operation_id.as_str(),
            request_digest: request_digest.as_str(),
            execution_budget_id,
            directive_budget_id: None,
            root_chain_id,
            audit_chain_root_id: root_chain_id,
            thread_id: root_chain_id,
            launch_generation: "recovery-generation",
            owner_incarnation: &owner_incarnation,
            authority: &authority,
            now_ms: now,
        })
        .unwrap();
    accounting
        .issue_resource_operation(operation_id.as_str(), request_digest.as_str(), now + 1)
        .unwrap();

    let occupancy_start = lillux::time::occupancy_now().unwrap();
    let occupancy_limit = lillux::time::OccupancyLimit::new(
        occupancy_start.clone(),
        maximum_occupancy_milliseconds * 1_000_000,
    )
    .unwrap();
    let mut attached_identity = base_identity.clone();
    attached_identity
        .bind_execution_resources(
            vec![ryeos_engine::contracts::ExecutionResourceSelection {
                stable_id: authority.stable_resource_id.clone(),
                class: authority.resource_class.clone(),
                matched_facts: BTreeMap::new(),
                observation_contract_digest: authority
                    .observation_contract_digest
                    .as_str()
                    .to_owned(),
                device_binding_digest: "2".repeat(64),
                access: ryeos_engine::contracts::ExecutionResourceAccess::DeploymentVisible,
                enforcement:
                    ryeos_engine::contracts::ExecutionResourceEnforcement::DeploymentVisible,
                character_devices: Vec::new(),
            }],
            vec![ryeos_accounting::ResourceOperationBinding {
                version: ryeos_accounting::RESOURCE_OPERATION_BINDING_VERSION,
                owner_gate_id: owner_gate_id.clone(),
                operation_id: operation_id.clone(),
                request_digest: request_digest.clone(),
                owner_incarnation: ryeos_accounting::HexDigest::new(owner_incarnation).unwrap(),
                stable_resource_id: authority.stable_resource_id.clone(),
                authority_digest: authority.authority_digest.clone(),
                meter_contract_digest: authority.meter.contract_digest.clone(),
                clock_contract_digest,
                maximum_occupancy_milliseconds: Some(maximum_occupancy_milliseconds),
            }],
            Some(1),
            Some(occupancy_start),
            Some(occupancy_limit),
            Some(1_000),
        )
        .unwrap();
    let planned_scope = serde_json::json!({
        "version": 3,
        "control_timeout": {"secs": 1, "nanos": 0},
        "configuration": {"version": 3, "backend": {
            "implementation": "linux_cgroup_v2", "parent": "/fixture/delegation"
        }},
        "backend": {"implementation": "linux_cgroup_v2",
            "boot_id": "00000000-0000-4000-8000-000000000000",
            "parent": {"filesystem": {"device": 1}, "inode": 2},
            "name": "resource-owner-recovery"}
    });
    let allocation: lillux::ProcessScopeAllocation =
        serde_json::from_value(planned_scope.clone()).unwrap();
    let mut bound_scope = planned_scope;
    bound_scope["version"] = 5.into();
    bound_scope["backend"]["directory"] =
        serde_json::json!({"filesystem": {"device": 1}, "inode": 3});
    let recovery: lillux::ProcessScopeRecovery = serde_json::from_value(bound_scope).unwrap();
    attached_identity.process_scope = Some(recovery.clone());
    state
        .state_store
        .reserve_process_resource_launch(&ProcessResourceReservationRecord {
            owner_kind: "pooled_session".to_owned(),
            owner_coordinate: "pool-resource-recovery".to_owned(),
            daemon_generation_id: ryeos_app::runtime_db::daemon_generation_id().to_owned(),
            selections: attached_identity.resource_selections.clone(),
            allocation_limit: attached_identity.resource_allocation_limit.unwrap(),
            runtime_custody: None,
            launch_authority:
                ryeos_app::runtime_db::ProcessResourceLaunchAuthority::LocalProcessScope {
                    allocation,
                    recovery: Some(recovery),
                },
        })
        .unwrap();
    state
        .state_store
        .attach_pooled_resource_owner("pool-resource-recovery", &attached_identity)
        .unwrap();

    // First startup has lost the accounting service. Cleanup proof must still
    // release capacity, while the exact owner and operation remain retryable.
    super::reconcile::reconcile_process_resource_owners(&state).unwrap();
    let retained = state.state_store.process_resource_owners().unwrap();
    assert_eq!(retained.len(), 1);
    assert!(retained[0].cleanup_proved);
    assert_eq!(
        accounting
            .resource_operation_state(operation_id.as_str())
            .unwrap(),
        ryeos_accounting::ResourceBudgetState::Issued
    );

    // Restoring the same ledger completes settlement and clears ownership.
    // A repeated startup pass is an exact no-op rather than a second charge.
    state.accounting = Some(accounting.clone());
    super::reconcile::reconcile_process_resource_owners(&state).unwrap();
    assert!(
        state
            .state_store
            .process_resource_owners()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        accounting
            .resource_operation_state(operation_id.as_str())
            .unwrap(),
        ryeos_accounting::ResourceBudgetState::ChargedReservedMaximum
    );
    let charged = accounting
        .account_snapshot(execution_budget_id)
        .unwrap()
        .remove(0)
        .committed;
    super::reconcile::reconcile_process_resource_owners(&state).unwrap();
    assert_eq!(
        accounting
            .account_snapshot(execution_budget_id)
            .unwrap()
            .remove(0)
            .committed,
        charged
    );
    // The ledger closes into the census after every alias is gone.
    drop(state);
    drop(accounting);
    accounting_owner.close().unwrap();
}

/// The Store owner sits between the directory and the application so
/// destructuring drops the application before the Store closes. It stays on
/// the building thread.
pub(super) fn build_test_state() -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    AppState,
) {
    let tmpdir = tempfile::TempDir::new().unwrap();
    let runtime_db_path = ryeos_app::test_support::TestStateStore::runtime_state_dir(tmpdir.path())
        .join("runtime.sqlite3");
    let key_path = tmpdir.path().join("identity/node-key.pem");
    let config = ryeos_node_runtime::config::Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        db_path: runtime_db_path.clone(),
        uds_path: tmpdir.path().join("test.sock"),
        app_root: tmpdir.path().to_path_buf(),
        node_signing_key_path: key_path.clone(),
        authorized_keys_dir: tmpdir.path().join("auth"),
    };
    let identity = ryeos_node_runtime::identity::NodeIdentity::create(&key_path).unwrap();
    let signer = Arc::new(ryeos_app::state_store::NodeIdentitySigner::from_identity(
        &identity,
    ));
    let mut head_trust = ryeos_state::refs::TrustStore::new();
    head_trust.insert(
        identity.fingerprint().to_string(),
        identity.verifying_key().clone(),
    );
    let write_barrier = ryeos_app::write_barrier::WriteBarrier::new();
    let store_owner = ryeos_app::test_support::TestStateStore::open_with_barrier(
        tmpdir.path(),
        signer,
        write_barrier.clone(),
        Arc::new(head_trust),
    )
    .unwrap();
    let state_store = std::sync::Arc::clone(store_owner.store());
    let engine = Arc::new(ryeos_engine::engine::Engine::new(
        ryeos_engine::kind_registry::KindRegistry::empty(),
        ryeos_engine::parsers::ParserDispatcher::new(
            ryeos_engine::parsers::ParserRegistry::empty(),
            Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
        ),
        Vec::new(),
    ));
    let kind_profiles = Arc::new(ryeos_app::kind_profiles::KindProfileRegistry::build(None));
    let events = Arc::new(ryeos_app::event_store_service::EventStoreService::new(
        state_store.clone(),
    ));
    events.set_shared_replay_budget(6_291_456).unwrap();
    let event_streams = Arc::new(ryeos_app::event_stream::ThreadEventHub::new(16));
    let threads = Arc::new(
        ryeos_app::thread_lifecycle::ThreadLifecycleService::new_for_test_with_site_id(
            state_store.clone(),
            engine.clone(),
            kind_profiles.clone(),
            events.clone(),
            event_streams.clone(),
            "site:recovery-testhost",
        )
        .unwrap(),
    );
    let commands = Arc::new(ryeos_app::command_service::CommandService::new(
        state_store.clone(),
        kind_profiles,
        events.clone(),
    ));
    let node_config = ryeos_app::node_config::NodeConfigSnapshot {
        stale_bindings: Vec::new(),
        unadmitted_commands: Vec::new(),
        external_execution: Vec::new(),
        runtime_snapshot_production: Vec::new(),
        runtime_snapshot_qualification: Vec::new(),
        guest_runtime_materialization: Vec::new(),
        bundles: vec![],
        routes: vec![],
        commands: vec![],
    };

    let controller_lifetime = store_owner.controller_lifetime();
    let state = AppState {
        config: Arc::new(config),
        daemon_build: ryeos_app::build_info::get(),
        isolation: Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        state_store,
        engine,
        resolution_cache: std::sync::Arc::new(ryeos_app::resolution_cache::ResolutionCache::new(
            128,
        )),
        engine_cache: ryeos_app::engine_cache::EngineCache::new(Default::default()),
        identity: Arc::new(identity),
        threads,
        live_input: Arc::new(ryeos_app::live_input_queue::LiveInputQueue::new()),
        events,
        event_streams,
        commands,
        callback_tokens: Arc::new(ryeos_app::callback_token::CallbackCapabilityStore::new()),
        thread_auth: Arc::new(ryeos_app::callback_token::ThreadAuthStore::new()),
        controller_lifetime,
        extensions: Arc::new(ryeos_app::extension_state::ExtensionState::new()),
        write_barrier: Arc::new(write_barrier),
        state_tasks: Default::default(),
        started_at: std::time::Instant::now(),
        started_at_iso: String::new(),
        catalog_health: ryeos_app::state::CatalogHealth {
            status: "ok".into(),
            missing_services: vec![],
        },
        services: Arc::new(ryeos_api::registry::build_service_registry()),
        service_descriptors: ryeos_api::handlers::ALL,
        node_config: Arc::new(node_config),
        external_placement_backends: Arc::new(Default::default()),
        external_candidate_connectors: Arc::new(Default::default()),
        external_provider_configurations: Arc::new(Default::default()),
        external_candidate_imports: Arc::new(Default::default()),
        node_policy: Arc::new(
            ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
                ryeos_node_runtime::node_policy::default_launch_trust_record(),
                ryeos_node_runtime::node_policy::default_authorization_record(),
                ryeos_node_runtime::node_policy::shipped_event_storage_record(),
                ryeos_node_runtime::node_policy::shipped_thread_attachments_record(),
                ryeos_node_runtime::node_policy::shipped_approval_ceiling_record(),
                ryeos_node_runtime::node_policy::shipped_candidate_integration_record(),
                Arc::new(
                    ryeos_engine::history_policy::ResolvedNodeThreadHistoryPolicy::test_policy(),
                ),
            ]),
        ),
        vault: Arc::new(ryeos_app::vault::EmptyVault),
        provider_env: std::sync::Arc::new(ryeos_app::vault::ProviderEnvironment::none()),
        route_handlers: Default::default(),
        vault_ceilings: std::sync::Arc::new(ryeos_app::vault::VaultCeilings::operator_only(
            "fp:test-operator",
        )),
        command_registry: Arc::new(
            ryeos_runtime::CommandRegistry::from_records(&[], &Default::default()).unwrap(),
        ),
        authorizer: Arc::new(ryeos_runtime::authorizer::Authorizer::new()),
        ignore_matcher: Arc::new(
            ryeos_app::ignore::IgnoreMatcher::from_config(&ryeos_app::ignore::IgnoreConfig {
                patterns: Vec::new(),
            })
            .unwrap(),
        ),
        sync_include: std::sync::Arc::new(ryeos_state::project_sync::SyncInclude::for_tests()),
        vault_fingerprint: None,
        accounting: None,
        persistent_sessions: Arc::new(ryeos_app::persistent_session::PersistentSessionPool::new()),
        execution_resources: Arc::new(
            ryeos_app::execution_resources::ExecutionResourcePool::deny_all(),
        ),
        scoped_producer_authorities: Arc::new(Default::default()),
        scoped_producer_processes: Arc::new(Default::default()),
        qualification_workspace_custody: Arc::new(Default::default()),
    };
    (tmpdir, store_owner, state)
}

pub(super) fn thread_record(
    thread_id: &str,
    project_root: Option<std::path::PathBuf>,
    project_authority: ryeos_state::objects::ExecutionProjectAuthority,
) -> NewThreadRecord {
    NewThreadRecord {
        thread_id: thread_id.to_string(),
        chain_root_id: thread_id.to_string(),
        kind: "graph".to_string(),
        item_ref: "graph:test/recovery".to_string(),
        executor_ref: "executor:test/runtime".to_string(),
        launch_mode: "detached".to_string(),
        current_site_id: "site:test".to_string(),
        origin_site_id: "site:test".to_string(),
        upstream_thread_id: None,
        requested_by: Some("user:test".to_string()),
        backend_kind: None,
        project_root,
        project_authority,
        base_project_snapshot_hash: None,
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: Some(ryeos_state::objects::CapturedThreadHistoryPolicy {
            retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
            canonical_item_ref: "graph:test/recovery".to_string(),
            item_content_hash: "a".repeat(64),
            item_signer_fingerprint: Some("b".repeat(64)),
            item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
            kind_schema_content_hash: "c".repeat(64),
            resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                node_policy: ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(
                ),
            },
        }),
        owner: Some(ryeos_app::state_store::fixture_owner()),
    }
}

fn principal() -> EffectivePrincipal {
    EffectivePrincipal::Local(Principal {
        fingerprint: "fp:test".to_string(),
        scopes: vec!["execute".to_string()],
    })
}

fn projectless_resume() -> ResumeContext {
    ResumeContext {
        kind: "graph".to_string(),
        item_ref: "graph:test/recovery".to_string(),
        ref_bindings: BTreeMap::new(),
        product_selections: Vec::new(),
        launch_mode: "detached".to_string(),
        parameters: serde_json::json!({}),
        project_context: ProjectContext::None,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        lifecycle_authority: ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE,
        stable_project_identity: None,
        local_overlay_root: None,
        original_snapshot_hash: None,
        original_pushed_head_ref: None,
        state_root: None,
        current_site_id: "site:test".to_string(),
        origin_site_id: "site:test".to_string(),
        requested_by: principal(),
        execution_hints: ExecutionHints::default(),
        scheduled_fire: None,
        effective_caps: Vec::new(),
        parent_delegation_caps: None,
        thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
        workspace_input: None,
        evaluator_origin_chain: None,
        executor_ref: Some("executor:test/runtime".to_string()),
        runtime_ref: Some("runtime:test/graph".to_string()),
        live_root_identity: None,
        confined_workspace: None,
    }
}

fn live_resume(project: &std::path::Path) -> ResumeContext {
    let project = project.to_path_buf();
    let authority = ryeos_state::objects::ExecutionProjectAuthority::live(
        project.clone(),
        format!("local:{}", project.display()),
        ryeos_state::objects::LiveProjectAccess::ReadWrite,
        ryeos_state::objects::LiveFilesystemConfinement::standard_fixed_parents(),
        ryeos_state::objects::EnvironmentAuthority::None,
        Vec::new(),
    )
    .unwrap();
    ResumeContext {
        project_context: ProjectContext::LocalPath {
            path: project.clone(),
        },
        live_root_identity: ResumeContext::live_root_identity_for_test(&authority).unwrap(),
        project_authority: authority,
        stable_project_identity: Some(
            ryeos_app::launch_metadata::StableProjectIdentity::from_path(&project, "site:test")
                .unwrap(),
        ),
        ..projectless_resume()
    }
}

fn resume_intent(thread_id: &str) -> super::reconcile::ResumeIntent {
    super::reconcile::ResumeIntent {
        thread_id: thread_id.to_string(),
        chain_root_id: thread_id.to_string(),
        resume_context: projectless_resume(),
        launch_driver: ryeos_state::objects::ExecutionLaunchDriver::DirectItemExecutor,
        prior_status: "created".to_string(),
        kind: super::reconcile::ResumeKind::AdmittedRoot,
    }
}

#[tokio::test]
async fn shared_recovery_dispatch_settles_only_the_unreconstructable_target() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let bad = "T-bad-recovery";
    state
        .state_store
        .create_thread_for_test(&thread_record(
            bad,
            None,
            ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        ))
        .unwrap();

    super::dispatch_resume_intents(&state, vec![resume_intent(bad)])
        .await
        .unwrap();
    let bad_thread = state.state_store.get_thread(bad).unwrap().unwrap();
    assert_eq!(bad_thread.status, "failed");
    assert_eq!(
        state
            .state_store
            .get_thread_result(bad)
            .unwrap()
            .unwrap()
            .outcome_code
            .as_deref(),
        Some("resume_rebuild_failed")
    );
    super::ensure_recovery_targets_classified(&state, &BTreeSet::from([bad.to_string()])).unwrap();

    let unrelated = "T-unrelated";
    state
        .state_store
        .create_thread_for_test(&thread_record(
            unrelated,
            None,
            ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        ))
        .expect("unrelated project admission remains usable");
    assert_eq!(
        state
            .state_store
            .get_thread(unrelated)
            .unwrap()
            .unwrap()
            .status,
        "created"
    );
}

#[tokio::test]
async fn a_resume_whose_launch_record_names_no_covering_authority_settles_as_rebuild_failed() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread = "T-no-covering-authority";
    state
        .state_store
        .create_thread_for_test(&thread_record(
            thread,
            None,
            ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        ))
        .unwrap();
    state.state_store.mark_thread_running(thread, None).unwrap();
    // A launch record exists, but it names no covering authority to judge.
    state
        .state_store
        .seed_launch_metadata(
            thread,
            &RuntimeLaunchMetadata::default()
                .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::DirectItemExecutor)
                .with_resume_context(projectless_resume()),
        )
        .unwrap();

    super::dispatch_resume_intents(&state, vec![resume_intent(thread)])
        .await
        .unwrap();

    let detail = state.state_store.get_thread(thread).unwrap().unwrap();
    assert_eq!(detail.status, "failed");
    let result = state
        .state_store
        .get_thread_result(thread)
        .unwrap()
        .unwrap();
    assert_eq!(
        result.outcome_code.as_deref(),
        Some(ryeos_executor::execution::runner::RESUME_REBUILD_FAILED)
    );
    super::ensure_recovery_targets_classified(&state, &BTreeSet::from([thread.to_string()]))
        .unwrap();
}

#[tokio::test]
async fn resume_dispatch_settles_a_no_longer_admitted_live_root_and_continues() {
    let (tmpdir, _state_owner, state) = build_test_state();
    // A live checkout no key has registered: the node's operator could still
    // name it, but the key that launched this run is not the operator.
    let project = tmpdir.path().join("unregistered-checkout");
    std::fs::create_dir_all(&project).unwrap();
    let refused = "T-live-not-admitted";
    let live = live_resume(&project);
    state
        .state_store
        .create_thread_for_test(&thread_record(
            refused,
            Some(project.clone()),
            live.project_authority.clone(),
        ))
        .unwrap();
    let mut refused_intent = resume_intent(refused);
    refused_intent.resume_context = live;

    // The next intent is not a live-root run; it must still be dispatched.
    // It carries no launch metadata, so dispatch reaches the rebuild step and
    // settles it there, which proves the loop went past the refused intent.
    let following = "T-after-refusal";
    state
        .state_store
        .create_thread_for_test(&thread_record(
            following,
            None,
            ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        ))
        .unwrap();

    super::dispatch_resume_intents(&state, vec![refused_intent, resume_intent(following)])
        .await
        .unwrap();

    let outcome_of = |thread_id: &str| {
        assert_eq!(
            state
                .state_store
                .get_thread(thread_id)
                .unwrap()
                .unwrap()
                .status,
            "failed"
        );
        state
            .state_store
            .get_thread_result(thread_id)
            .unwrap()
            .unwrap()
            .outcome_code
    };
    assert_eq!(
        outcome_of(refused).as_deref(),
        Some(ryeos_executor::execution::runner::RESUME_PROJECT_NOT_ADMITTED)
    );
    assert_eq!(
        outcome_of(following).as_deref(),
        Some("resume_rebuild_failed")
    );
    super::ensure_recovery_targets_classified(
        &state,
        &BTreeSet::from([refused.to_string(), following.to_string()]),
    )
    .unwrap();
}

#[test]
fn an_unchecked_live_root_identity_is_recorded_on_the_resumed_thread_with_its_reason() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    for (thread_id, reason) in [
        ("T-unchecked-boot", "different_boot"),
        ("T-unchecked-unavailable", "boot_id_unavailable"),
    ] {
        state
            .state_store
            .create_thread_for_test(&thread_record(
                thread_id,
                None,
                ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
            ))
            .unwrap();
        state
            .threads
            .record_live_root_identity_unchecked(thread_id, reason)
            .unwrap();
        let events = state
            .state_store
            .replay_events(thread_id, Some(thread_id), None, 16, 1024 * 1024)
            .unwrap()
            .events;
        let unchecked: Vec<_> = events
            .iter()
            .filter(|event| event.event_type == "live_root_identity_unchecked")
            .collect();
        assert_eq!(unchecked.len(), 1, "{thread_id}");
        assert_eq!(unchecked[0].payload["reason"], reason);
    }
}

#[tokio::test]
async fn shared_recovery_dispatch_never_overwrites_a_competing_claim() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread_id = "T-claimed-recovery";
    state
        .state_store
        .create_thread_for_test(&thread_record(
            thread_id,
            None,
            ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        ))
        .unwrap();
    state
        .state_store
        .claim_thread_launch_active(
            thread_id,
            "claim-live",
            ryeos_app::runtime_db::daemon_generation_id(),
        )
        .unwrap()
        .expect("competing launch claim");

    super::dispatch_resume_intents(&state, vec![resume_intent(thread_id)])
        .await
        .unwrap();
    assert_eq!(
        state
            .state_store
            .get_thread(thread_id)
            .unwrap()
            .unwrap()
            .status,
        "created"
    );
    super::ensure_recovery_targets_classified(&state, &BTreeSet::from([thread_id.to_string()]))
        .unwrap();
}

fn seed_live_recovery(
    state: &AppState,
    thread_id: &str,
    project: &std::path::Path,
) -> ResumeContext {
    let resume = live_resume(project);
    state
        .state_store
        .create_thread_for_test(&thread_record(
            thread_id,
            Some(project.to_path_buf()),
            resume.project_authority.clone(),
        ))
        .unwrap();
    state
        .state_store
        .mark_thread_running(thread_id, None)
        .unwrap();
    state
        .state_store
        .seed_launch_metadata(
            thread_id,
            &RuntimeLaunchMetadata::default()
                .with_native_resume(NativeResumeSpec::default())
                .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::ManagedRuntime)
                .with_resume_context(resume.clone()),
        )
        .unwrap();
    resume
}

#[tokio::test]
async fn periodic_recovery_waits_only_the_thread_with_a_missing_live_root() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let projects = tempfile::tempdir().unwrap();
    let project = projects.path().join("missing-project");
    std::fs::create_dir(&project).unwrap();
    std::fs::create_dir(project.join(ryeos_engine::AI_DIR)).unwrap();
    seed_live_recovery(&state, "T-missing-root", &project);
    std::fs::remove_dir_all(&project).unwrap();

    let report = super::reconcile::reconcile_live_threads(&state)
        .await
        .unwrap();
    assert!(report.active_thread_ids.contains("T-missing-root"));
    let waiting = state
        .state_store
        .get_thread("T-missing-root")
        .unwrap()
        .unwrap();
    assert_eq!(waiting.status, "running");
    assert_eq!(
        waiting
            .runtime
            .recovery_wait
            .as_ref()
            .map(|wait| wait.reason.as_str()),
        Some("waiting_for_project_authority")
    );

    state
        .state_store
        .create_thread_for_test(&thread_record(
            "T-other-project",
            None,
            ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        ))
        .expect("unrelated project remains usable during the authority wait");
}

/// The root of a dedicated session whose lease ended while the node was down:
/// the session settled terminal, the root is a running row with a dead process
/// and a native-resume declaration. Startup recovery must finalize it failed
/// with the typed `dedicated_session_settled` outcome, collect no resume
/// intent, and leave the session terminal.
#[tokio::test]
async fn startup_recovery_does_not_resume_the_root_of_a_terminal_dedicated_session() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let projects = tempfile::tempdir().unwrap();
    let project = projects.path().join("project");
    std::fs::create_dir(&project).unwrap();
    std::fs::create_dir(project.join(ryeos_engine::AI_DIR)).unwrap();
    seed_live_recovery(&state, "T-ended-session-root", &project);
    let db = &state.state_store;
    db.create_credential_profile(NewCredentialProfile {
        activation: ryeos_app::runtime_db::CredentialActivation::Ceremony,
        profile_id: "profile-ended-session",
        owner_principal: "fp:test",
        owner_identity: &"pid:v1:0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e"
            .parse()
            .unwrap(),
        home_id: "home-ended-session",
    })
    .unwrap();
    let generation = db
        .acquire_credential_profile("profile-ended-session", "fp:test", "worker-ended")
        .unwrap();
    db.admit_dedicated_session(NewDedicatedSession {
        placement_thread_id: "T-ended-session-root",
        chain_root_id: "T-ended-session-root",
        owner_principal: "fp:test",
        admitted_capsule_hash: &"a".repeat(64),
        workspace_id: "W-ended-session",
        candidate_required: false,
        candidate_disposition: DedicatedCandidateDisposition::OwnerDecision,
        credential_profile_id: "profile-ended-session",
        credential_generation: generation,
        credential_lock_owner: "worker-ended",
    })
    .unwrap();
    db.fail_dedicated_session_start(
        "T-ended-session-root",
        "worker-ended",
        1,
        "lease ended",
        true,
    )
    .unwrap();

    let report = super::reconcile::reconcile_active_threads(&state)
        .await
        .unwrap();

    assert!(report.resume_intents.is_empty());
    let root = db.get_thread("T-ended-session-root").unwrap().unwrap();
    assert_eq!(root.status, "failed");
    let result = db
        .get_thread_result("T-ended-session-root")
        .unwrap()
        .unwrap();
    assert_eq!(
        result.outcome_code.as_deref(),
        Some("dedicated_session_settled")
    );
    let session = db
        .dedicated_session("T-ended-session-root")
        .unwrap()
        .unwrap();
    assert_eq!(session.state, "terminal");
}

/// A detached window member whose slot was admitted but whose launch never
/// took a claim (the state a failed requeue at shutdown leaves behind): the
/// row is still `created`, holds an admitted window row, and has no process.
/// Startup reconciliation finalizes it as an interrupted spawn; the
/// post-reconcile window recovery then releases its slot without launching
/// it again.
#[tokio::test]
async fn an_admitted_unclaimed_detached_window_member_is_finalized_and_its_slot_released() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let db = &state.state_store;
    let thread_id = "T-admitted-unclaimed-member";
    db.create_thread_for_test(&thread_record(
        thread_id,
        None,
        ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
    ))
    .unwrap();
    let admitted = db
        .launch_window_enqueue(
            thread_id,
            "detached:admitted-unclaimed",
            1,
            None,
            lillux::time::timestamp_millis(),
        )
        .unwrap();
    assert_eq!(admitted, vec![thread_id.to_string()]);
    assert!(db.launch_window_is_member(thread_id).unwrap());
    assert!(!db.launch_window_is_queued(thread_id).unwrap());
    assert!(db.get_launch_claim(thread_id).unwrap().is_none());

    let report = super::reconcile::reconcile_active_threads(&state)
        .await
        .unwrap();

    assert!(
        !report
            .resume_intents
            .iter()
            .any(|intent| intent.thread_id == thread_id)
    );
    let thread = db.get_thread(thread_id).unwrap().unwrap();
    assert_eq!(thread.status, "failed");
    assert_eq!(
        db.get_thread_result(thread_id)
            .unwrap()
            .unwrap()
            .outcome_code
            .as_deref(),
        Some("interrupted_spawn")
    );
    // Reconciliation settles the row only; the slot stays held until the
    // window recovery sees the hard terminal.
    assert!(
        db.launch_window_launched_members()
            .unwrap()
            .contains(&thread_id.to_string())
    );

    let launched = ryeos_executor::execution::launch::prepare_launch_window_recovery(&state)
        .unwrap()
        .into_iter()
        .map(|(child_thread_id, _)| child_thread_id)
        .collect::<Vec<_>>();

    assert!(
        !launched.iter().any(|id| id == thread_id),
        "a finalized member must not be launched again, got {launched:?}"
    );
    assert!(!db.launch_window_is_member(thread_id).unwrap());
    assert_eq!(db.get_thread(thread_id).unwrap().unwrap().status, "failed");
}

/// A detached follow child whose launch window admitted it but whose launch
/// never took a claim: the waiter is `waiting`, the child row is `created`
/// with its complete pre-launch authority, and its window row is admitted,
/// not queued. Startup reconciliation must leave the child unfinalized, and
/// follow reconciliation must re-drive exactly that child's launch.
#[tokio::test]
async fn an_admitted_unclaimed_follow_child_is_redriven() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let db = &state.state_store;
    let parent = "T-admitted-follow-parent";
    let child = "T-admitted-follow-child";
    let follow_key = "wk-admitted-follow";
    seed_waiting_follow_child(&state, follow_key, parent, child);
    let admitted = db
        .launch_window_enqueue(
            child,
            &format!("follow:{follow_key}"),
            1,
            None,
            lillux::time::timestamp_millis(),
        )
        .unwrap();
    assert_eq!(admitted, vec![child.to_string()]);
    assert!(db.launch_window_is_member(child).unwrap());
    assert!(!db.launch_window_is_queued(child).unwrap());
    assert!(!db.launch_window_is_cancelled(child).unwrap());
    assert!(db.get_launch_claim(child).unwrap().is_none());

    super::reconcile::reconcile_active_threads(&state)
        .await
        .unwrap();

    let child_row = db.get_thread(child).unwrap().unwrap();
    assert_eq!(child_row.status, "created");
    assert!(db.get_thread_result(child).unwrap().is_none());
    assert!(db.launch_window_is_member(child).unwrap());
    assert!(!db.launch_window_is_queued(child).unwrap());

    let actions = super::reconcile::reconcile_follow(&state).unwrap();
    let relaunch = actions
        .iter()
        .filter_map(|action| match action {
            super::reconcile::FollowReconcileAction::RelaunchChild { child_thread_id } => {
                Some(child_thread_id.as_str())
            }
            super::reconcile::FollowReconcileAction::Resume { .. } => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        relaunch,
        vec![child],
        "an admitted, unclaimed follow child must be re-driven once, got {actions:?}"
    );
    assert_eq!(db.get_thread(child).unwrap().unwrap().status, "created");
}

/// Seed `parent` suspended on a `waiting` follow waiter whose one slot names
/// `child`, and `child` as a `created` detached root carrying the complete
/// pre-launch authority (resume context, sealed request, parent context) that
/// agrees with that slot. The child has no launch claim and no process.
fn seed_waiting_follow_child(state: &AppState, follow_key: &str, parent: &str, child: &str) {
    let db = &state.state_store;
    let sealed = ryeos_app::thread_lifecycle::SealedRootExecutionRequest::storage_test_fixture();
    db.create_thread_for_test(&thread_record(
        parent,
        None,
        ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
    ))
    .unwrap();
    db.create_thread_for_test(&NewThreadRecord {
        thread_id: child.to_string(),
        chain_root_id: child.to_string(),
        kind: "graph_run".to_string(),
        item_ref: sealed.item_ref().to_string(),
        executor_ref: sealed.executor_ref().to_string(),
        launch_mode: "detached".to_string(),
        current_site_id: "site:test".to_string(),
        origin_site_id: "site:test".to_string(),
        upstream_thread_id: None,
        requested_by: Some("session:test".to_string()),
        project_root: None,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        base_project_snapshot_hash: None,
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: Some(sealed.captured_history_policy().clone()),
        owner: Some(ryeos_app::state_store::fixture_owner()),
        backend_kind: None,
    })
    .unwrap();

    db.reserve_follow(&ryeos_app::runtime_db::NewFollowWaiter {
        follow_key: follow_key.to_string(),
        parent_thread_id: parent.to_string(),
        parent_chain_root_id: parent.to_string(),
        follow_node: "n".to_string(),
        graph_run_id: "g".to_string(),
        step_count: 0,
        frontier_id: None,
        fanout: false,
        expected_children: 1,
        child_project_authority: None,
    })
    .unwrap();
    let spec_hash = ryeos_app::runtime_db::follow_child_spec_hash(
        sealed.item_ref(),
        &BTreeMap::new(),
        &Vec::new(),
        &serde_json::json!(null),
        None,
    )
    .unwrap();
    db.set_follow_child(
        follow_key,
        0,
        sealed.item_ref(),
        &spec_hash,
        child,
        child,
        &sealed,
    )
    .unwrap();
    db.set_follow_parent_successor(follow_key, &format!("S-{parent}"))
        .unwrap();
    db.mark_follow_waiting(follow_key).unwrap();

    db.seed_launch_metadata(child, &pending_follow_child_metadata(parent))
        .unwrap();
}

// ── Why a launch-window member was tombstoned ───────────────────────────
//
// Real: the StateStore and its follow-waiter, child-link, stop and window
// tables. Substituted: these states hold no spend ledger, so the shared-budget
// refusal of a settled tip is judged by the test; every other fact the cause
// reads is the durable one.

/// Seed `parent` suspended on a `waiting` follow waiter whose slots name
/// `children` in order, each a `created` detached root linked to `parent` as
/// a follow child.
fn seed_waiting_cohort(state: &AppState, follow_key: &str, parent: &str, children: &[&str]) {
    let db = &state.state_store;
    let sealed = ryeos_app::thread_lifecycle::SealedRootExecutionRequest::storage_test_fixture();
    db.create_thread_for_test(&thread_record(
        parent,
        None,
        ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
    ))
    .unwrap();
    db.reserve_follow(&ryeos_app::runtime_db::NewFollowWaiter {
        follow_key: follow_key.to_string(),
        parent_thread_id: parent.to_string(),
        parent_chain_root_id: parent.to_string(),
        follow_node: "n".to_string(),
        graph_run_id: "g".to_string(),
        step_count: 0,
        frontier_id: None,
        fanout: true,
        expected_children: children.len() as u32,
        child_project_authority: None,
    })
    .unwrap();
    let spec_hash = ryeos_app::runtime_db::follow_child_spec_hash(
        sealed.item_ref(),
        &BTreeMap::new(),
        &Vec::new(),
        &serde_json::json!(null),
        None,
    )
    .unwrap();
    for (index, child) in children.iter().enumerate() {
        db.create_thread_for_test(&thread_record(
            child,
            None,
            ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        ))
        .unwrap();
        db.set_follow_child(
            follow_key,
            index as u32,
            sealed.item_ref(),
            &spec_hash,
            child,
            child,
            &sealed,
        )
        .unwrap();
        db.record_child_link(parent, child, "follow").unwrap();
    }
    db.set_follow_parent_successor(follow_key, &format!("S-{parent}"))
        .unwrap();
    db.mark_follow_waiting(follow_key).unwrap();
}

/// Settle `thread_id` as a failed member, as a refused reservation does.
fn fail_member(state: &AppState, thread_id: &str) {
    state
        .state_store
        .finalize_thread(
            thread_id,
            &FinalizeThreadRecord {
                status: "failed".to_string(),
                outcome_code: Some("failed".to_string()),
                result_json: None,
                error_json: None,
                artifacts: Vec::new(),
                final_cost: None,
                managed_envelope: None,
                result_project_snapshot_hash: None,
                result_workspace_output_capture_hash: None,
            },
        )
        .unwrap();
}

/// The cause of `member`'s tombstone, with `refused` the only settled tip the
/// shared execution budget refused.
fn cause_with_refused(
    state: &AppState,
    member: &str,
    refused: &'static str,
) -> ryeos_app::cascade::TombstoneCause {
    let thread = state.state_store.get_thread(member).unwrap().unwrap();
    ryeos_app::cascade::tombstone_cause_with_refusal_judge(state, &thread, &|_, tip| {
        Ok(tip.thread_id == refused)
    })
    .unwrap()
}

#[test]
fn a_member_whose_sibling_the_shared_budget_refused_is_budget_exhausted() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    seed_waiting_cohort(
        &state,
        "wk-cause-refused",
        "T-cause-parent",
        &["T-cause-refused", "T-cause-member"],
    );
    fail_member(&state, "T-cause-refused");

    assert_eq!(
        cause_with_refused(&state, "T-cause-member", "T-cause-refused"),
        ryeos_app::cascade::TombstoneCause::BudgetExhausted
    );
    // Without a ledger recording the refusal, the shipped judge proves no
    // budget halt and keeps the ancestor-cancel cause.
    let member = state
        .state_store
        .get_thread("T-cause-member")
        .unwrap()
        .unwrap();
    assert_eq!(
        ryeos_app::cascade::tombstone_cause(&state, &member).unwrap(),
        ryeos_app::cascade::TombstoneCause::AncestorCancelled
    );
}

#[test]
fn a_stopped_ancestor_keeps_the_ancestor_cancel_cause_over_a_refused_sibling() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    seed_waiting_cohort(
        &state,
        "wk-cause-stopped",
        "T-stop-parent",
        &["T-stop-refused", "T-stop-member"],
    );
    fail_member(&state, "T-stop-refused");
    state
        .state_store
        .request_thread_stop(
            "T-stop-parent",
            &ryeos_app::state_store::StopRequest::new(
                ryeos_app::state_store::StopIntent::Cancel,
                ryeos_app::state_store::StopRequestOrigin::Explicit,
                ryeos_app::state_store::StopRequester::Node("node:test".to_owned()),
            ),
        )
        .unwrap();

    assert_eq!(
        cause_with_refused(&state, "T-stop-member", "T-stop-refused"),
        ryeos_app::cascade::TombstoneCause::AncestorCancelled
    );
}

#[test]
fn a_member_with_no_refused_sibling_is_ancestor_cancelled() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    seed_waiting_cohort(
        &state,
        "wk-cause-none",
        "T-none-parent",
        &["T-none-failed", "T-none-member", "T-none-queued"],
    );
    // A sibling failed for another reason, and one never settled.
    fail_member(&state, "T-none-failed");

    assert_eq!(
        cause_with_refused(&state, "T-none-member", "T-not-a-sibling"),
        ryeos_app::cascade::TombstoneCause::AncestorCancelled
    );
    // The member's own refusal is not a sibling's.
    fail_member(&state, "T-none-queued");
    assert_eq!(
        cause_with_refused(&state, "T-none-queued", "T-none-queued"),
        ryeos_app::cascade::TombstoneCause::AncestorCancelled
    );
}

/// A member tombstoned by a budget halt while its launch claim was live is
/// left alone by unowned settlement and finalized by its launcher, under that
/// claim, as budget exhausted.
#[test]
fn a_claimed_member_of_a_halted_window_is_finalized_budget_exhausted_by_its_launcher() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let db = &state.state_store;
    let member = "T-claimed-member";
    seed_waiting_cohort(
        &state,
        "wk-claimed",
        "T-claimed-parent",
        &["T-claimed-refused", member],
    );
    db.launch_window_enqueue(
        member,
        "follow:wk-claimed",
        1,
        None,
        lillux::time::timestamp_millis(),
    )
    .unwrap();
    db.claim_thread_launch(member, "claim-member", "test-generation")
        .unwrap();
    assert_eq!(
        db.launch_window_cancel_members(&[member.to_string()], lillux::time::timestamp_millis())
            .unwrap(),
        vec![member.to_string()]
    );
    fail_member(&state, "T-claimed-refused");

    // Unowned settlement never finalizes a row whose launch claim is live.
    assert_eq!(
        ryeos_app::cascade::settle_tombstoned_member(&state, member).unwrap(),
        None
    );
    assert_eq!(db.get_thread(member).unwrap().unwrap().status, "created");
    assert!(db.launch_window_is_cancelled(member).unwrap());

    // The launcher's decision: the cause read back, then its own finalize.
    let cause = cause_with_refused(&state, member, "T-claimed-refused");
    assert_eq!(cause, ryeos_app::cascade::TombstoneCause::BudgetExhausted);
    let owner = db.get_launch_claim(member).unwrap().unwrap().claimed_by;
    ryeos_app::cascade::finalize_tombstoned_launch(&state, member, &owner, cause).unwrap();

    assert_eq!(db.get_thread(member).unwrap().unwrap().status, "cancelled");
    let result = db.get_thread_result(member).unwrap().unwrap();
    assert_eq!(
        result.outcome_code.as_deref(),
        Some(ryeos_app::cascade::BUDGET_EXHAUSTED_OUTCOME_CODE)
    );
    let failure: ryeos_runtime::RuntimeFailure =
        serde_json::from_value(result.error.expect("typed failure")).unwrap();
    assert_eq!(
        failure.code,
        ryeos_app::cascade::BUDGET_EXHAUSTED_OUTCOME_CODE
    );
    assert_eq!(failure.diagnostic_locator.thread_id, member);
}

/// The complete pre-launch authority of a fresh detached follow child under
/// `parent`, built from the sealed storage fixture so every identity agrees
/// with the waiter slot that fixture also fills.
fn pending_follow_child_metadata(parent: &str) -> RuntimeLaunchMetadata {
    let sealed = ryeos_app::thread_lifecycle::SealedRootExecutionRequest::storage_test_fixture();
    let signed_descriptor = |body: &str, seed: u8| {
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]);
        let document = lillux::signature::sign_content(body, &key, "#", None);
        let header =
            lillux::signature::parse_signature_line(document.lines().next().unwrap(), "#", None)
                .unwrap();
        (document, header.content_hash, header.signer_fingerprint)
    };
    let (runtime_document, runtime_hash, runtime_signer) =
        signed_descriptor("runtime: fixture\n", 51);
    let (protocol_document, protocol_hash, protocol_signer) =
        signed_descriptor("protocol: fixture\n", 52);
    let mut metadata = RuntimeLaunchMetadata::default()
        .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::ManagedRuntime)
        .with_resume_context(ResumeContext {
            kind: "graph_run".to_string(),
            item_ref: sealed.item_ref().to_string(),
            ref_bindings: BTreeMap::new(),
            product_selections: Vec::new(),
            launch_mode: "detached".to_string(),
            parameters: serde_json::json!({}),
            project_context: ProjectContext::None,
            project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
            lifecycle_authority:
                ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE,
            stable_project_identity: None,
            live_root_identity: None,
            confined_workspace: None,
            local_overlay_root: None,
            original_snapshot_hash: None,
            original_pushed_head_ref: None,
            state_root: None,
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            requested_by: EffectivePrincipal::Local(Principal {
                fingerprint: "session:test".to_string(),
                scopes: Vec::new(),
            }),
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            effective_caps: Vec::new(),
            parent_delegation_caps: Some(Vec::new()),
            thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            workspace_input: None,
            evaluator_origin_chain: None,
            executor_ref: Some(sealed.executor_ref().to_string()),
            runtime_ref: Some(sealed.runtime_ref().to_string()),
        })
        .with_admitted_artifact_identity(
            ryeos_state::objects::AdmittedLaunchArtifactIdentity::ManagedRuntime {
                runtime_ref: sealed.runtime_ref().to_string(),
                runtime_content_hash: runtime_hash,
                runtime_signer_fingerprint: runtime_signer,
                protocol_ref: "protocol:test/runtime".to_string(),
                protocol_content_hash: protocol_hash,
                protocol_signer_fingerprint: protocol_signer,
                executor_ref: sealed.executor_ref().to_string(),
                executor_content_hash: "c".repeat(64),
                executor_bundle_manifest_hash: "d".repeat(64),
                executor_bundle_signer_fingerprint: "3".repeat(64),
            },
        )
        .with_admitted_execution_closure(
            ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
                prepared_runtime_launch: serde_json::json!({
                    "runtime_data": {},
                    "required_secrets": [],
                    "runtime_facts": {},
                    "binding_records": {},
                    "execution_dependencies": {},
                    "config_contributors": [],
                    "financial_authority": null,
                    "external_effect_authority": null,
                }),
                runtime_descriptor_document: runtime_document,
                protocol_descriptor_document: protocol_document,
                executor_blob_hash: "c".repeat(64),
            },
        )
        .with_execution_realization_hash("e".repeat(64))
        .with_sealed_root_request(sealed);
    metadata.follow_parent_context = Some(
        ryeos_app::launch_metadata::PersistedParentExecutionContext {
            parent_thread_id: parent.to_string(),
            hard_limits: serde_json::Value::Null,
            depth: 0,
            accounting_scope: None,
            thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
        },
    );
    metadata
}

/// Seed the running root `thread_id` of a freshly admitted dedicated session
/// (session state `admitted`, credential lock held by its worker).
fn seed_dedicated_session_root(state: &AppState, thread_id: &str, project: &std::path::Path) {
    seed_live_recovery(state, thread_id, project);
    let db = &state.state_store;
    let profile = format!("profile-{thread_id}");
    let home = format!("home-{thread_id}");
    let workspace = format!("W-{thread_id}");
    let worker = format!("worker-{thread_id}");
    db.create_credential_profile(NewCredentialProfile {
        activation: ryeos_app::runtime_db::CredentialActivation::Ceremony,
        profile_id: &profile,
        owner_principal: "fp:test",
        owner_identity: &"pid:v1:0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e"
            .parse()
            .unwrap(),
        home_id: &home,
    })
    .unwrap();
    let generation = db
        .acquire_credential_profile(&profile, "fp:test", &worker)
        .unwrap();
    db.admit_dedicated_session(NewDedicatedSession {
        placement_thread_id: thread_id,
        chain_root_id: thread_id,
        owner_principal: "fp:test",
        admitted_capsule_hash: &"a".repeat(64),
        workspace_id: &workspace,
        candidate_required: false,
        candidate_disposition: DedicatedCandidateDisposition::OwnerDecision,
        credential_profile_id: &profile,
        credential_generation: generation,
        credential_lock_owner: &worker,
    })
    .unwrap();
}

/// Everything a restart must leave untouched on a held root: the chain's
/// events (count and last hash), the root thread's status and the resume
/// budget.
fn held_root_footprint(state: &AppState, thread_id: &str) -> (usize, Option<String>, String, u32) {
    let events = state
        .state_store
        .replay_events(thread_id, None, None, 10_000, usize::MAX)
        .unwrap()
        .events;
    let last_hash = events.last().and_then(|event| event.event_hash.clone());
    let status = state
        .state_store
        .get_thread(thread_id)
        .unwrap()
        .unwrap()
        .status;
    let attempts = state.state_store.get_resume_attempts(thread_id).unwrap();
    (events.len(), last_hash, status, attempts)
}

/// A restart holds the root of a dedicated session that is not running and not
/// terminal: no resume intent, no resume budget spent, the chain head unmoved,
/// the root still running, and the typed hold reason reported. Every
/// non-running, non-terminal state goes through the same real path.
#[tokio::test]
async fn startup_recovery_holds_the_root_of_a_dedicated_session_that_is_not_running() {
    for session_state in [
        "freezing",
        "frozen",
        "verifying",
        "qualifying",
        "publish_ready",
        "publishing",
        "discarding",
    ] {
        let (_tmpdir, _state_owner, state) = build_test_state();
        let projects = tempfile::tempdir().unwrap();
        let project = projects.path().join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(project.join(ryeos_engine::AI_DIR)).unwrap();
        let thread_id = "T-held-session-root";
        seed_dedicated_session_root(&state, thread_id, &project);
        let qualification = (session_state == "qualifying").then_some("{}");
        state
            .state_store
            .with_runtime_sql_for_test(|connection| {
                Ok(connection.execute(
                    "UPDATE dedicated_session SET state=?1, candidate_qualification_json=?2
                     WHERE placement_thread_id=?3",
                    rusqlite::params![session_state, qualification, thread_id],
                )?)
            })
            .unwrap();
        let before = held_root_footprint(&state, thread_id);
        assert_eq!(before.2, "running", "{session_state}");

        let report = super::reconcile::reconcile_active_threads(&state)
            .await
            .unwrap();

        assert!(report.resume_intents.is_empty(), "{session_state}");
        assert_eq!(
            report.held_roots.get(thread_id).copied(),
            Some(ryeos_app::dedicated_session_service::DEDICATED_SESSION_HOLDS_CANDIDATE),
            "{session_state}"
        );
        assert_eq!(
            held_root_footprint(&state, thread_id),
            before,
            "{session_state}"
        );
        let session = state
            .state_store
            .dedicated_session(thread_id)
            .unwrap()
            .unwrap();
        assert_eq!(session.state, session_state);

        // Readiness boundary: the held root is owned by its session, so the
        // ownership check that gates Ready accepts it and nothing moves.
        super::ensure_recovery_targets_classified(&state, &report.active_thread_ids)
            .unwrap_or_else(|error| panic!("{session_state}: readiness refused: {error:#}"));
        assert_eq!(
            held_root_footprint(&state, thread_id),
            before,
            "{session_state} after readiness"
        );
    }
}

#[tokio::test]
async fn periodic_recovery_permanently_refuses_only_the_structurally_invalid_root() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join(ryeos_engine::AI_DIR),
        b"not a directory",
    )
    .unwrap();
    seed_live_recovery(&state, "T-invalid-root", project.path());

    super::reconcile::reconcile_live_threads(&state)
        .await
        .unwrap();
    let refused = state
        .state_store
        .get_thread("T-invalid-root")
        .unwrap()
        .unwrap();
    assert_eq!(refused.status, "failed");
    assert_eq!(
        state
            .state_store
            .get_thread_result("T-invalid-root")
            .unwrap()
            .unwrap()
            .outcome_code
            .as_deref(),
        Some("project_authority_invalid")
    );
    assert!(refused.runtime.recovery_wait.is_none());

    state
        .state_store
        .create_thread_for_test(&thread_record(
            "T-other-after-refusal",
            None,
            ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        ))
        .expect("unrelated project remains usable after permanent refusal");
}

fn seed_in_process_handler_record(
    state: &AppState,
    record: NewThreadRecord,
) -> InProcessHandlerControl {
    let owner = state
        .state_store
        .register_in_process_handler(&record.thread_id)
        .unwrap();
    state
        .state_store
        .create_in_process_root_with_events_and_launch_metadata(
            &record,
            vec![NewEventRecord {
                event_type: ryeos_state::event_types::THREAD_STARTED.to_string(),
                storage_class: "indexed".to_string(),
                payload: serde_json::json!({}),
            }],
            &RuntimeLaunchMetadata::default()
                .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler)
                .with_in_process_lifecycle_authority(
                    ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_NON_RECOVERABLE,
                ),
            &owner,
        )
        .unwrap();
    owner
}

fn seed_in_process_handler(state: &AppState, thread_id: &str) -> InProcessHandlerControl {
    seed_in_process_handler_record(
        state,
        thread_record(
            thread_id,
            None,
            ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        ),
    )
}

#[tokio::test]
async fn live_recovery_boundary_recognizes_exact_daemon_handler_owner() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread_id = "T-live-daemon-owned-handler";
    let owner = seed_in_process_handler(&state, thread_id);
    let report = super::reconcile::reconcile_live_threads(&state)
        .await
        .unwrap();
    assert!(report.active_thread_ids.contains(thread_id));
    super::ensure_recovery_targets_classified(&state, &report.active_thread_ids).unwrap();

    // A persisted reservation alone must not impersonate a still-running
    // daemon task after its exact volatile owner has been released.
    state
        .state_store
        .unregister_in_process_handler(thread_id, &owner)
        .unwrap();
    super::ensure_recovery_targets_classified(&state, &report.active_thread_ids)
        .expect_err("ownerless nonterminal handler still needs reconciliation");
}

fn seed_in_process_reservation_without_root(state: &AppState, thread_id: &str, phase: &str) {
    let launch_metadata = in_process_launch_metadata_json();
    state
        .state_store
        .with_runtime_sql_for_test(|connection| {
            let transaction = connection.unchecked_transaction()?;
            transaction.execute(
                "INSERT INTO thread_runtime (
                    thread_id, chain_root_id, pid, pgid, metadata, launch_metadata
                 ) VALUES (?1, ?1, NULL, NULL, NULL, ?2)",
                rusqlite::params![thread_id, launch_metadata],
            )?;
            transaction.execute(
                "INSERT INTO in_process_handler_reservation (
                    thread_id, phase, created_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, 1, 1)",
                rusqlite::params![thread_id, phase],
            )?;
            Ok(transaction.commit()?)
        })
        .unwrap();
}

fn in_process_launch_metadata_json() -> String {
    let value = serde_json::to_value(
        RuntimeLaunchMetadata::default()
            .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler)
            .with_in_process_lifecycle_authority(
                ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_NON_RECOVERABLE,
            ),
    )
    .unwrap();
    lillux::canonical_json(&value).unwrap()
}

fn seed_in_process_reservation_for_existing_root(state: &AppState, thread_id: &str, phase: &str) {
    let launch_metadata = in_process_launch_metadata_json();
    let updated = state
        .state_store
        .with_runtime_sql_for_test(|connection| {
            let transaction = connection.unchecked_transaction()?;
            let updated = transaction.execute(
                "UPDATE thread_runtime
                    SET launch_metadata = ?2
                  WHERE thread_id = ?1",
                rusqlite::params![thread_id, launch_metadata],
            )?;
            transaction.execute(
                "INSERT INTO in_process_handler_reservation (
                    thread_id, phase, created_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, 1, 1)",
                rusqlite::params![thread_id, phase],
            )?;
            transaction.commit()?;
            Ok(updated)
        })
        .unwrap();
    assert_eq!(updated, 1);
}

fn seed_pending_in_process_reservation_without_root(state: &AppState, thread_id: &str) {
    seed_in_process_reservation_without_root(state, thread_id, "pending");
}

fn regress_in_process_reservation_to_pending(state: &AppState, thread_id: &str) {
    let changed = state
        .state_store
        .with_runtime_sql_for_test(|connection| {
            Ok(connection.execute(
                "UPDATE in_process_handler_reservation
                            SET phase = 'pending', updated_at_ms = 1
                      WHERE thread_id = ?1 AND phase = 'running'",
                rusqlite::params![thread_id],
            )?)
        })
        .unwrap();
    assert_eq!(changed, 1);
}

fn set_in_process_reservation_phase(state: &AppState, thread_id: &str, phase: &str) {
    let changed = state
        .state_store
        .with_runtime_sql_for_test(|connection| {
            Ok(connection.execute(
                "UPDATE in_process_handler_reservation
                            SET phase = ?2, updated_at_ms = 1
                      WHERE thread_id = ?1",
                rusqlite::params![thread_id, phase],
            )?)
        })
        .unwrap();
    assert_eq!(changed, 1);
}

fn delete_in_process_reservation(state: &AppState, thread_id: &str) {
    let changed = state
        .state_store
        .with_runtime_sql_for_test(|connection| {
            Ok(connection.execute(
                "DELETE FROM in_process_handler_reservation WHERE thread_id = ?1",
                rusqlite::params![thread_id],
            )?)
        })
        .unwrap();
    assert_eq!(changed, 1);
}

fn assert_service_interrupted(state: &AppState, thread_id: &str, recovery_mode: &str) {
    let thread = state.state_store.get_thread(thread_id).unwrap().unwrap();
    assert_eq!(thread.status, "failed");
    assert_eq!(
        thread
            .runtime
            .launch_metadata
            .as_ref()
            .and_then(|metadata| metadata.launch_driver),
        Some(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler)
    );
    let result = state
        .state_store
        .get_thread_result(thread_id)
        .unwrap()
        .unwrap();
    assert_eq!(result.outcome_code.as_deref(), Some("service_interrupted"));
    let error = result.error.unwrap();
    assert_eq!(error["code"].as_str(), Some("service_interrupted"));
    assert_eq!(error["recovery_mode"].as_str(), Some(recovery_mode));
}

#[test]
fn exact_terminal_postcommit_repair_republishes_the_persisted_terminal_event() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread_id = "T-service-postcommit-repair";
    let owner = seed_in_process_handler(&state, thread_id);
    let mut subscriber = state.event_streams.subscribe(thread_id);
    let terminal = FinalizeThreadRecord {
        status: "completed".to_string(),
        outcome_code: Some("success".to_string()),
        result_json: Some(serde_json::json!({"ok": true})),
        error_json: None,
        artifacts: Vec::new(),
        final_cost: None,
        managed_envelope: None,
        result_project_snapshot_hash: None,
        result_workspace_output_capture_hash: None,
    };

    state
        .state_store
        .finalize_in_process_handler_owned(thread_id, &owner, &terminal)
        .unwrap();
    assert!(
        state
            .state_store
            .delete_thread_projection_events_for_test(thread_id)
            .unwrap()
            > 0
    );
    assert!(
        state
            .state_store
            .latest_thread_events(thread_id, 1)
            .unwrap()
            .is_empty()
    );
    assert!(
        state
            .state_store
            .delete_thread_projection_row_for_test(thread_id)
            .unwrap()
    );
    assert!(state.state_store.get_thread(thread_id).unwrap().is_none());
    assert!(matches!(
        subscriber.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));

    state
        .threads
        .repair_recorded_service_terminal_postcommit(
            &ryeos_app::thread_lifecycle::ThreadFinalizeParams {
                thread_id: thread_id.to_string(),
                status: terminal.status.clone(),
                outcome_code: terminal.outcome_code.clone(),
                result: terminal.result_json.clone(),
                error: terminal.error_json.clone(),
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            },
        )
        .unwrap();

    let published = subscriber.try_recv().unwrap();
    assert_eq!(
        published.event_type,
        ryeos_state::event_types::THREAD_COMPLETED
    );
    assert!(
        state
            .state_store
            .settle_in_process_handler_reservation_owned(thread_id, &owner)
            .unwrap()
    );
    owner.mark_terminal_confirmed();
    assert!(
        state
            .state_store
            .delete_terminal_in_process_handler_reservation_owned(thread_id, &owner)
            .unwrap()
    );
    assert!(
        state
            .state_store
            .unregister_in_process_handler(thread_id, &owner)
            .unwrap()
    );
}

#[test]
fn shutdown_authoritative_audit_refuses_to_run_while_an_owner_is_active() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread_id = "T-service-shutdown-owner-gate";
    let owner = seed_in_process_handler(&state, thread_id);

    let error = super::audit_ownerless_in_process_reservations(&state)
        .expect_err("shutdown audit must not race a registered handler owner");
    assert!(
        error
            .to_string()
            .contains("requires an empty in-process owner registry")
    );
    assert_eq!(
        state
            .state_store
            .get_authoritative_root_thread_snapshot(thread_id)
            .unwrap()
            .unwrap()
            .status,
        ryeos_state::objects::ThreadStatus::Running
    );
    assert_eq!(
        state
            .state_store
            .in_process_handler_reservation(thread_id)
            .unwrap()
            .unwrap()
            .phase,
        ryeos_app::runtime_db::InProcessHandlerReservationPhase::Running
    );
    assert!(
        state
            .state_store
            .unregister_in_process_handler(thread_id, &owner)
            .unwrap()
    );
}

#[test]
fn shutdown_authoritative_audit_repairs_and_retires_an_ownerless_terminal() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread_id = "T-service-shutdown-terminal-repair";
    let owner = seed_in_process_handler(&state, thread_id);
    state
        .state_store
        .finalize_in_process_handler_owned(
            thread_id,
            &owner,
            &FinalizeThreadRecord {
                status: "completed".to_string(),
                outcome_code: Some("success".to_string()),
                result_json: Some(serde_json::json!({"ok": true})),
                error_json: None,
                artifacts: Vec::new(),
                final_cost: None,
                managed_envelope: None,
                result_project_snapshot_hash: None,
                result_workspace_output_capture_hash: None,
            },
        )
        .unwrap();
    assert!(
        state
            .state_store
            .unregister_in_process_handler(thread_id, &owner)
            .unwrap()
    );

    assert!(super::audit_ownerless_in_process_reservations(&state).unwrap());
    assert!(
        state
            .state_store
            .in_process_handler_reservation(thread_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        state
            .state_store
            .get_authoritative_root_thread_snapshot(thread_id)
            .unwrap()
            .unwrap()
            .status,
        ryeos_state::objects::ThreadStatus::Completed
    );
}

#[tokio::test]
async fn reservation_reconciliation_accepts_a_preconverged_discarded_pending_birth() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread_id = "T-service-race-discarded-birth";
    seed_pending_in_process_reservation_without_root(&state, thread_id);
    assert!(
        state
            .state_store
            .discard_uncommitted_in_process_handler_birth(thread_id)
            .unwrap()
    );

    let report = super::reconcile::reconcile_active_threads(&state)
        .await
        .unwrap();
    assert!(report.resume_intents.is_empty());
    assert!(
        state
            .state_store
            .in_process_handler_reservation(thread_id)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn reservation_reconciliation_accepts_a_preconverged_retired_terminal() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread_id = "T-service-race-retired-terminal";
    let owner = seed_in_process_handler(&state, thread_id);
    state
        .state_store
        .finalize_in_process_handler_owned(
            thread_id,
            &owner,
            &FinalizeThreadRecord {
                status: "completed".to_string(),
                outcome_code: Some("success".to_string()),
                result_json: Some(serde_json::json!({"ok": true})),
                error_json: None,
                artifacts: Vec::new(),
                final_cost: None,
                managed_envelope: None,
                result_project_snapshot_hash: None,
                result_workspace_output_capture_hash: None,
            },
        )
        .unwrap();
    assert!(
        state
            .state_store
            .settle_in_process_handler_reservation_owned(thread_id, &owner)
            .unwrap()
    );
    owner.mark_terminal_confirmed();
    assert!(
        state
            .state_store
            .delete_terminal_in_process_handler_reservation_owned(thread_id, &owner)
            .unwrap()
    );
    assert!(
        state
            .state_store
            .unregister_in_process_handler(thread_id, &owner)
            .unwrap()
    );

    let report = super::reconcile::reconcile_active_threads(&state)
        .await
        .unwrap();
    assert!(report.resume_intents.is_empty());
    assert_eq!(
        state
            .state_store
            .get_authoritative_root_thread_snapshot(thread_id)
            .unwrap()
            .unwrap()
            .status,
        ryeos_state::objects::ThreadStatus::Completed
    );
}

#[tokio::test]
async fn startup_reconciliation_discards_pending_in_process_birth_without_root() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread_id = "T-service-pending-no-root";
    seed_pending_in_process_reservation_without_root(&state, thread_id);

    let report = super::reconcile::reconcile_active_threads(&state)
        .await
        .unwrap();

    assert!(report.resume_intents.is_empty());
    assert!(
        state
            .state_store
            .get_launch_metadata(thread_id)
            .unwrap()
            .is_none()
    );
    assert!(
        state
            .state_store
            .in_process_handler_reservations_after(
                None,
                ryeos_app::runtime_db::IN_PROCESS_HANDLER_RECONCILE_PAGE_SIZE,
            )
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn startup_reconciliation_rejects_committed_reservation_phases_without_a_root() {
    for (phase, expected) in [
        ("running", "running in-process reservation"),
        (
            "terminal_confirmed",
            "terminal-confirmed in-process reservation",
        ),
    ] {
        let (_tmpdir, _state_owner, state) = build_test_state();
        let thread_id = format!("T-service-{phase}-no-root");
        seed_in_process_reservation_without_root(&state, &thread_id, phase);

        let error = super::reconcile::reconcile_active_threads(&state)
            .await
            .expect_err("committed reservation phase without CAS root must fail closed");
        assert!(error.to_string().contains(expected), "error={error:#}");
    }
}

#[tokio::test]
async fn startup_reconciliation_rejects_terminal_phase_against_running_root() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread_id = "T-service-terminal-phase-running-root";
    let owner = seed_in_process_handler(&state, thread_id);
    set_in_process_reservation_phase(&state, thread_id, "terminal_confirmed");
    state
        .state_store
        .unregister_in_process_handler(thread_id, &owner)
        .unwrap();

    let error = super::reconcile::reconcile_active_threads(&state)
        .await
        .expect_err("terminal reservation phase must contradict a running CAS root");
    assert!(
        error
            .to_string()
            .contains("terminal-confirmed in-process reservation"),
        "error={error:#}"
    );
}

#[tokio::test]
async fn startup_reconciliation_rejects_every_reservation_phase_against_created_root() {
    for phase in ["pending", "running", "terminal_confirmed"] {
        let (_tmpdir, _state_owner, state) = build_test_state();
        let thread_id = format!("T-service-{phase}-created-root");
        state
            .state_store
            .create_thread_for_test(&thread_record(
                &thread_id,
                None,
                ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
            ))
            .unwrap();
        seed_in_process_reservation_for_existing_root(&state, &thread_id, phase);

        let error = super::reconcile::reconcile_active_threads(&state)
            .await
            .expect_err("an in-process reservation cannot authorize a Created root");
        assert!(
            error
                .to_string()
                .contains("contradicts authoritative status created"),
            "phase={phase}, error={error:#}"
        );
    }
}

#[tokio::test]
async fn startup_reconciliation_rejects_nonterminal_in_process_root_without_reservation() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread_id = "T-service-running-without-reservation";
    let owner = seed_in_process_handler(&state, thread_id);
    delete_in_process_reservation(&state, thread_id);
    state
        .state_store
        .unregister_in_process_handler(thread_id, &owner)
        .unwrap();

    let error = super::reconcile::reconcile_active_threads(&state)
        .await
        .expect_err("running in-process root without reservation must fail closed");
    assert!(
        error.to_string().contains("has no durable reservation"),
        "error={error:#}"
    );
}

#[tokio::test]
async fn startup_reconciliation_advances_pending_committed_root_before_owner_loss_settlement() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread_id = "T-service-pending-committed";
    let owner = seed_in_process_handler(&state, thread_id);
    regress_in_process_reservation_to_pending(&state, thread_id);
    state
        .state_store
        .unregister_in_process_handler(thread_id, &owner)
        .unwrap();

    let report = super::reconcile::reconcile_active_threads(&state)
        .await
        .unwrap();

    assert!(report.resume_intents.is_empty());
    assert_service_interrupted(&state, thread_id, "startup");
    assert!(
        state
            .state_store
            .in_process_handler_reservations_after(
                None,
                ryeos_app::runtime_db::IN_PROCESS_HANDLER_RECONCILE_PAGE_SIZE,
            )
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn startup_reconciliation_fails_running_in_process_handler_without_resume() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let owner = seed_in_process_handler(&state, "T-service-running");
    state
        .state_store
        .unregister_in_process_handler("T-service-running", &owner)
        .unwrap();

    let report = super::reconcile::reconcile_active_threads(&state)
        .await
        .unwrap();

    assert!(report.resume_intents.is_empty());
    assert!(!report.active_thread_ids.contains("T-service-running"));
    assert_service_interrupted(&state, "T-service-running", "startup");
    assert!(
        state
            .state_store
            .in_process_handler_reservations_after(
                None,
                ryeos_app::runtime_db::IN_PROCESS_HANDLER_RECONCILE_PAGE_SIZE,
            )
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn reservation_reconciliation_terminalizes_ownerless_root_without_projection_visibility() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread_id = "T-service-stale-projection";
    let owner = seed_in_process_handler(&state, thread_id);
    state
        .state_store
        .unregister_in_process_handler(thread_id, &owner)
        .unwrap();
    state
        .state_store
        .set_thread_projection_status_for_test(thread_id, "completed")
        .unwrap();

    let report = super::reconcile::reconcile_active_threads(&state)
        .await
        .unwrap();

    assert!(!report.active_thread_ids.contains(thread_id));
    assert_service_interrupted(&state, thread_id, "startup");
    assert!(
        state
            .state_store
            .in_process_handler_reservations_after(
                None,
                ryeos_app::runtime_db::IN_PROCESS_HANDLER_RECONCILE_PAGE_SIZE,
            )
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn live_reconciliation_preserves_a_registered_in_process_handler() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread_id = "T-service-owned";
    let owner = seed_in_process_handler(&state, thread_id);

    let report = super::reconcile::reconcile_live_threads(&state)
        .await
        .unwrap();

    assert!(report.resume_intents.is_empty());
    assert!(report.active_thread_ids.contains(thread_id));
    assert_eq!(
        state
            .state_store
            .get_thread(thread_id)
            .unwrap()
            .unwrap()
            .status,
        "running"
    );
    assert!(
        state
            .state_store
            .is_in_process_handler_active(thread_id)
            .unwrap()
    );
    assert!(
        state
            .state_store
            .unregister_in_process_handler(thread_id, &owner)
            .unwrap()
    );
}

#[tokio::test]
async fn live_reconciliation_fails_an_unregistered_in_process_handler_idempotently() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let thread_id = "T-service-orphan";
    let mut record = thread_record(
        thread_id,
        None,
        ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
    );
    record.usage_subject = Some(ryeos_state::UsageSubject {
        namespace: "test".to_string(),
        subject: "service-orphan".to_string(),
    });
    record.usage_subject_asserted_by = Some("user:test".to_string());
    let owner = seed_in_process_handler_record(&state, record);
    state
        .state_store
        .unregister_in_process_handler(thread_id, &owner)
        .unwrap();

    let first = super::reconcile::reconcile_live_threads(&state)
        .await
        .unwrap();
    let second = super::reconcile::reconcile_live_threads(&state)
        .await
        .unwrap();

    assert!(first.resume_intents.is_empty());
    assert!(second.resume_intents.is_empty());
    assert_service_interrupted(&state, thread_id, "live");
    assert!(
        state
            .state_store
            .in_process_handler_reservations_after(
                None,
                ryeos_app::runtime_db::IN_PROCESS_HANDLER_RECONCILE_PAGE_SIZE,
            )
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        state
            .state_store
            .get_thread(thread_id)
            .unwrap()
            .unwrap()
            .project_authority,
        Some(ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS)
    );
    let events = state
        .state_store
        .latest_thread_events(thread_id, 16)
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.event_type == "thread_failed")
            .count(),
        1
    );
    let created = events
        .iter()
        .find(|event| event.event_type == "thread_created")
        .unwrap();
    assert_eq!(
        created.payload["usage_subject"]["namespace"].as_str(),
        Some("test")
    );
    assert_eq!(
        created.payload["usage_subject"]["subject"].as_str(),
        Some("service-orphan")
    );
    assert_eq!(
        created.payload["usage_subject_asserted_by"].as_str(),
        Some("user:test")
    );
}

/// Retain in this node's CAS a complete admitted structured-session capsule
/// and return its content hash with its structured protocol identity: the
/// profile hash and per-schema hashes a committed hosted command must retain.
/// Dedicated recovery resolves the session's authority from exactly this
/// object.
fn store_structured_session_capsule(state: &AppState) -> (String, String, serde_json::Value) {
    use ryeos_state::objects::{
        AdmittedDirectCommandClosure, AdmittedExecutionClosure, AdmittedLaunchArtifactIdentity,
        AdmittedPersistentSessionCapsule, AdmittedStructuredSessionProfile,
        DirectExecutableIdentity, DirectRootSourceIdentity, DirectRuntimeIdentity,
        DirectRuntimeSourceSpace, PERSISTENT_SESSION_CAPSULE_KIND,
        PERSISTENT_SESSION_CAPSULE_SCHEMA_VERSION, PersistentSessionLifecycleContract,
        PersistentSessionWireContract,
    };

    let contract = serde_json::json!({"fixture":"terminal-replay", "schema_version":ryeos_state::objects::STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION, "configuration_absence":{"absolute_paths":[],"startup_ancestor_paths":[],"route_ancestor_paths":[]}, "auxiliary_configs":[], "runtime_configs":[], "external_candidate":null, "workload_client":null});
    let profile_hash = ryeos_state::objects::canonical_value_digest(&contract).unwrap();
    let schema_hashes =
        std::collections::BTreeMap::from([("request.json".to_owned(), "e".repeat(64))]);
    let exact_program = serde_json::json!({"fixture":"terminal-replay"});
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
                lillux::canonical_json(&serde_json::json!({}))
                    .unwrap()
                    .as_bytes(),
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
            execution_plan: serde_json::json!({}),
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
    let hash = state
        .state_store
        .pinned_state_authority()
        .unwrap()
        .cas_store()
        .unwrap()
        .store_object(&capsule.to_value().unwrap())
        .unwrap();
    (
        hash,
        profile_hash,
        serde_json::to_value(schema_hashes).unwrap(),
    )
}

#[tokio::test]
async fn hosted_startup_replays_root_outboxes_before_detaching_the_old_worker_epoch() {
    let (tmpdir, _state_owner, state) = build_test_state();
    let session_id = "T-hosted-root-replay";
    let workspace_id = "W-hosted-root-replay";
    let worker_id = "worker-hosted-root-replay";
    let profile_id = "P-hosted-root-replay";
    let (capsule_hash, protocol_profile_hash, protocol_schema_hashes) =
        store_structured_session_capsule(&state);
    let base_snapshot = "b".repeat(64);
    let request_digest = "c".repeat(64);
    let observation_digest = "d".repeat(64);

    state
        .state_store
        .create_thread_for_test(&thread_record(
            session_id,
            None,
            ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        ))
        .unwrap();
    state
        .state_store
        .mark_thread_running(session_id, None)
        .unwrap();

    let workspace_root = tmpdir.path().join("hosted-workspace");
    std::fs::create_dir(&workspace_root).unwrap();
    state
        .state_store
        .reserve_execution_workspace(
            workspace_id,
            &base_snapshot,
            workspace_root.to_str().unwrap(),
        )
        .unwrap();
    state
        .state_store
        .transition_execution_workspace(
            workspace_id,
            &[WorkspaceState::Reserved],
            WorkspaceState::Constructing,
            None,
        )
        .unwrap();
    // Worker attachment and dedicated contact happen under this daemon's
    // registered launch owner, as they did in the daemon that later died.
    let claim = state
        .state_store
        .claim_thread_launch_active(session_id, "claim-hosted-replay", "launch-hosted-replay")
        .unwrap()
        .expect("the hosted root launch is claimed");
    let launch_owner = claim.claimed_by.clone();
    state
        .state_store
        .claim_execution_workspace_construction(workspace_id, session_id, &launch_owner)
        .unwrap();
    // Dedicated contact requires the root's exact retained membership in the
    // constructed view, bound before any descriptor contact.
    let view_identity = "hosted-root-replay-view";
    state
        .state_store
        .bind_execution_workspace(WorkspaceBinding {
            workspace_output_partition_identity: None,
            base_output_capture_hash: None,
            workspace_id,
            thread_id: session_id,
            launch_owner: Some(&launch_owner),
            backend_id: Some("native"),
            backend_version: Some("fixture-build"),
            pinned_root_identities: Some("fixture-pinned-roots"),
            mount_identity: Some(view_identity),
        })
        .unwrap();
    state
        .state_store
        .bind_thread_workspace(
            session_id,
            &ryeos_app::runtime_db::RuntimeWorkspaceBinding {
                workspace_id: workspace_id.to_owned(),
                view_identity: view_identity.to_owned(),
                borrower_launch_owner: claim.owner,
            },
        )
        .unwrap();

    state
        .state_store
        .create_credential_profile(NewCredentialProfile {
            activation: ryeos_app::runtime_db::CredentialActivation::Ceremony,
            profile_id,
            owner_principal: "fp:test",
            owner_identity:
                &"pid:v1:0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e"
                    .parse()
                    .unwrap(),
            home_id: "home-hosted-root-replay",
        })
        .unwrap();
    let credential_generation = state
        .state_store
        .acquire_credential_profile(profile_id, "fp:test", worker_id)
        .unwrap();
    state
        .state_store
        .admit_dedicated_session(NewDedicatedSession {
            placement_thread_id: session_id,
            chain_root_id: session_id,
            owner_principal: "fp:test",
            admitted_capsule_hash: &capsule_hash,
            workspace_id,
            candidate_required: false,
            candidate_disposition: DedicatedCandidateDisposition::OwnerDecision,
            credential_profile_id: profile_id,
            credential_generation,
            credential_lock_owner: worker_id,
        })
        .unwrap();
    let now = lillux::time::timestamp_millis() as i64;
    state
        .state_store
        .attach_worker_process(&WorkerProcessRecord {
            worker_instance_id: worker_id.to_owned(),
            boot_identity_hash: "e".repeat(64),
            session_capsule_hash: capsule_hash.clone(),
            boot_epoch: 1,
            lifecycle_generation: 1,
            process_identity: ryeos_app::process::ExecutionProcessIdentity {
                schema_version: ryeos_app::process::PROCESS_IDENTITY_SCHEMA_VERSION,
                process_scope: None,
                boot_id: "fixture-dead-boot".to_owned(),
                target_pid: 999_999,
                target_start_time_ticks: 1,
                group_leader_pid: 999_999,
                group_leader_start_time_ticks: 1,
                pid_namespace: lillux::current_pid_namespace().unwrap(),
                resource_selections: Vec::new(),
                resource_settlement_authority: None,
                resource_operations: Vec::new(),
                resource_allocation_limit: None,
                resource_occupancy_start: None,
                resource_occupancy_limit: None,
                resource_cleanup_allowance_ms: None,
            },
            control_channel_identity: "fd:fixture-dead".to_owned(),
            state: WorkerProcessState::Attached,
            daemon_generation_id: "dead-daemon-generation".to_owned(),
            placement_thread_id: session_id.to_owned(),
            cleanup_state: "owned".to_owned(),
            created_at_ms: now,
            updated_at_ms: now,
        })
        .unwrap();
    state
        .state_store
        .complete_worker_binding(worker_id, session_id, 1)
        .unwrap();

    let command_payload = serde_json::json!({
        "route_id":"session.start",
        "payload":{},
    });
    let command = state
        .state_store
        .reserve_dedicated_session_command(NewDedicatedSessionCommand {
            placement_thread_id: session_id,
            idempotency_key: "command-hosted-root-replay",
            worker_boot_epoch: 1,
            command_kind: "route",
            request_digest: &request_digest,
            payload: &command_payload,
        })
        .unwrap();
    state
        .state_store
        .mark_dedicated_command_contacted(session_id, command.command_sequence, 1)
        .unwrap();
    let response_batch = serde_json::json!({
        "events":[],
        "session_observations":[],
    });
    let observation_batch = serde_json::json!({
        "events":[
            {"event_type":"fixture.first","payload":{"value":1}},
            {"event_type":"fixture.second","payload":{"value":2}},
        ],
        // More than the former flat limit of 16, but legal for two worker
        // events under the admitted per-event ceiling. Repeated identical
        // binding observations are deliberately idempotent.
        "session_observations":(0..17).map(|_| serde_json::json!({
            "kind":"remote_thread",
            "id":"remote-thread-from-root",
        })).collect::<Vec<_>>(),
    });
    state
        .state_store
        .reserve_dedicated_observation_batch(
            session_id,
            1,
            1,
            2,
            None,
            &observation_digest,
            &observation_batch,
        )
        .unwrap();

    let committed_operation = ryeos_state::objects::canonical_value_digest(&serde_json::json!({
        "schema":"ryeos.hosted_command_fact.v1",
        "chain_root_id":session_id,
        "placement_thread_id":session_id,
        "command_sequence":command.command_sequence,
        "request_digest":request_digest,
        "event_type":"hosted_command.committed",
    }))
    .unwrap();
    let response_digest = ryeos_state::objects::canonical_value_digest(&response_batch).unwrap();
    let response_operation = ryeos_state::objects::canonical_value_digest(&serde_json::json!({
        "schema":"ryeos.hosted_command_fact.v1",
        "chain_root_id":session_id,
        "placement_thread_id":session_id,
        "command_sequence":command.command_sequence,
        "request_digest":request_digest,
        "event_type":"hosted_worker_command_observation_batch",
    }))
    .unwrap();
    let observation_operation = ryeos_state::objects::canonical_value_digest(&serde_json::json!({
        "schema":"ryeos.hosted_observation_batch_operation.v1",
        "chain_root_id":session_id,
        "placement_thread_id":session_id,
        "worker_boot_epoch":1,
        "batch_digest":observation_digest,
        "first_sequence":1,
        "through_sequence":2,
    }))
    .unwrap();
    state
        .threads
        .append_thread_events(
            session_id,
            session_id,
            &[
                NewEventRecord {
                    event_type: "hosted_command.committed".to_owned(),
                    storage_class: "indexed".to_owned(),
                    payload: serde_json::json!({
                        "schema":1,
                        "origin":"daemon_observed_io",
                        "operation_id":committed_operation,
                        "chain_root_id":session_id,
                        "placement_thread_id":session_id,
                        "command_sequence":command.command_sequence,
                        "request_digest":request_digest,
                        "worker_boot_epoch":1,
                        "command_kind":"route",
                        "route_id":"session.start",
                        "idempotency_key":"command-hosted-root-replay",
                        "canonical_command":command_payload,
                        "admitted_session_capsule_hash":capsule_hash,
                        "protocol_profile_hash":protocol_profile_hash,
                        "protocol_schema_hashes":protocol_schema_hashes,
                    }),
                },
                NewEventRecord {
                    event_type: "hosted_worker_command_observation_batch".to_owned(),
                    storage_class: "indexed".to_owned(),
                    payload: serde_json::json!({
                        "schema":1,
                        "origin":"daemon_observed_io",
                        "operation_id":response_operation,
                        "chain_root_id":session_id,
                        "placement_thread_id":session_id,
                        "command_sequence":command.command_sequence,
                        "request_digest":request_digest,
                        "worker_boot_epoch":1,
                        "response_digest":response_digest,
                        "succeeded":true,
                        "canonical_batch":response_batch,
                    }),
                },
                NewEventRecord {
                    event_type: "hosted_worker_observation_batch".to_owned(),
                    storage_class: "indexed".to_owned(),
                    payload: serde_json::json!({
                        "schema":1,
                        "origin":"daemon_observed_io",
                        "operation_id":observation_operation,
                        "chain_root_id":session_id,
                        "placement_thread_id":session_id,
                        "worker_boot_epoch":1,
                        "batch_digest":observation_digest,
                        "first_sequence":1,
                        "through_sequence":2,
                        "canonical_batch":observation_batch,
                    }),
                },
            ],
        )
        .unwrap()
        .unwrap();

    super::reconcile::reconcile_dedicated_worker_startup(&state)
        .await
        .unwrap();

    let recovered_command = state
        .state_store
        .reserve_dedicated_session_command(NewDedicatedSessionCommand {
            placement_thread_id: session_id,
            idempotency_key: "command-hosted-root-replay",
            worker_boot_epoch: 1,
            command_kind: "route",
            request_digest: &request_digest,
            payload: &command_payload,
        })
        .unwrap();
    assert_eq!(recovered_command.state, "completed");
    assert!(
        state
            .state_store
            .dedicated_observation_outbox_records()
            .unwrap()
            .is_empty()
    );
    let session = state
        .state_store
        .dedicated_session(session_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        session.remote_thread_id.as_deref(),
        Some("remote-thread-from-root")
    );
    assert_eq!(session.state, "recovering");
    assert!(session.worker_instance_id.is_none());
    assert!(session.worker_boot_epoch.is_none());
    let worker = state
        .state_store
        .worker_process(worker_id)
        .unwrap()
        .unwrap();
    assert_eq!(worker.state, WorkerProcessState::Dead);
    assert_eq!(worker.cleanup_state, "reaped");
}

/// A real worker process in its own group, with the thread that reaps it, so
/// a hard kill can prove the group gone.
#[cfg(target_os = "linux")]
struct LiveWorkerProcess {
    pid: u32,
    reaper: std::thread::JoinHandle<std::process::ExitStatus>,
}

/// Seed the root and dedicated session `thread_id`, then give the session a
/// live worker row for a real child process and put the session in
/// `session_state`. With `foreign_namespace` the recorded identity is in a
/// pid namespace this node cannot judge, so the worker can never be proved
/// retired and no signal is sent to it.
#[cfg(target_os = "linux")]
fn seed_session_with_live_worker(
    state: &AppState,
    thread_id: &str,
    project: &std::path::Path,
    session_state: &str,
    foreign_namespace: bool,
) -> LiveWorkerProcess {
    seed_dedicated_session_root(state, thread_id, project);
    let mut child =
        lillux::child_group::spawn_in_own_group(lillux::child_group::GroupChildRequest {
            program: "sleep".into(),
            args: vec!["30".into()],
            env: vec![("PATH".into(), std::env::var_os("PATH").unwrap_or_default())],
            cwd: std::env::temp_dir(),
            stdin: lillux::child_group::GroupChildStdio::Null,
            stdout: lillux::child_group::GroupChildStdio::Null,
            stderr: lillux::child_group::GroupChildStdio::Null,
        })
        .unwrap();
    let pid = child.id();
    let mut identity = ryeos_app::process::capture_execution_process_identity(
        i64::from(pid),
        Some(i64::from(pid)),
    )
    .unwrap();
    if foreign_namespace {
        identity.pid_namespace = "pid:[1]".to_owned();
    }
    let reaper = std::thread::spawn(move || child.wait().unwrap());
    let worker = format!("worker-{thread_id}");
    let now = lillux::time::timestamp_millis() as i64;
    state
        .state_store
        .with_runtime_sql_for_test(|connection| {
            connection.execute(
                "INSERT INTO worker_process (
                    worker_instance_id, boot_identity_hash, session_capsule_hash,
                    boot_epoch, lifecycle_generation, process_identity,
                    control_channel_identity, state, daemon_generation_id,
                    placement_thread_id, cleanup_state, created_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, ?3, 1, 1, ?4, 'fd:fixture', 'live', ?5, ?6, 'owned', ?7, ?7)",
                rusqlite::params![
                    worker,
                    "e".repeat(64),
                    "a".repeat(64),
                    serde_json::to_string(&identity).unwrap(),
                    ryeos_app::runtime_db::daemon_generation_id(),
                    thread_id,
                    now,
                ],
            )?;
            Ok(connection.execute(
                "UPDATE dedicated_session SET state=?1 WHERE placement_thread_id=?2",
                rusqlite::params![session_state, thread_id],
            )?)
        })
        .unwrap();
    LiveWorkerProcess { pid, reaper }
}

#[cfg(target_os = "linux")]
fn session_test_project(root: &std::path::Path) -> std::path::PathBuf {
    let project = root.join("project");
    std::fs::create_dir(&project).unwrap();
    std::fs::create_dir(project.join(ryeos_engine::AI_DIR)).unwrap();
    project
}

/// A finalised root leaves its session's live worker nobody to drive it: in
/// every running or recoverable state the worker is retired by its recorded
/// identity and reaped, the session goes terminal with the typed reason, and
/// the credential lock is released.
#[cfg(target_os = "linux")]
#[test]
fn a_finalised_root_retires_the_live_worker_of_every_running_session_state() {
    use ryeos_app::dedicated_session_service::{
        SESSION_SETTLED_ROOT_FINALIZED_REASON, SESSION_STATE_POLICY, SessionLocalSettle,
        SessionSettleGround, settle_session_without_worker,
    };
    let running: Vec<&str> = SESSION_STATE_POLICY
        .iter()
        .filter(|policy| policy.worker_fence_moves_session)
        .map(|policy| policy.state)
        .collect();
    assert_eq!(running.len(), 8);
    for session_state in running {
        let (_tmpdir, _state_owner, state) = build_test_state();
        let projects = tempfile::tempdir().unwrap();
        let project = session_test_project(projects.path());
        let thread_id = "T-finalised-live-worker";
        let process =
            seed_session_with_live_worker(&state, thread_id, &project, session_state, false);

        let outcome =
            settle_session_without_worker(&state, thread_id, SessionSettleGround::RootFinalized)
                .unwrap();

        assert_eq!(outcome, SessionLocalSettle::Settled, "{session_state}");
        let exit = process.reaper.join().unwrap();
        assert!(!exit.success(), "{session_state}: the worker was killed");
        assert!(
            !lillux::diagnostic_process_is_live(process.pid),
            "{session_state}"
        );
        let worker = state
            .state_store
            .worker_process(&format!("worker-{thread_id}"))
            .unwrap()
            .unwrap();
        assert_eq!(worker.state, WorkerProcessState::Dead, "{session_state}");
        assert_eq!(worker.cleanup_state, "reaped", "{session_state}");
        let session = state
            .state_store
            .dedicated_session(thread_id)
            .unwrap()
            .unwrap();
        assert_eq!(session.state, "terminal", "{session_state}");
        assert_eq!(
            session.terminal_reason.as_deref(),
            Some(SESSION_SETTLED_ROOT_FINALIZED_REASON),
            "{session_state}"
        );
        let profile = state
            .state_store
            .credential_profile(&format!("profile-{thread_id}"))
            .unwrap()
            .unwrap();
        assert!(profile.lock_owner.is_none(), "{session_state}");
    }
}

/// The candidate-holding states keep their worker row, session state and
/// credential lock exactly as they were; no process is signalled.
#[cfg(target_os = "linux")]
#[test]
fn a_finalised_root_leaves_a_candidate_holding_session_untouched() {
    use ryeos_app::dedicated_session_service::{
        SessionLocalSettle, SessionSettleGround, settle_session_without_worker,
    };
    for session_state in ["freezing", "frozen"] {
        let (_tmpdir, _state_owner, state) = build_test_state();
        let projects = tempfile::tempdir().unwrap();
        let project = session_test_project(projects.path());
        let thread_id = "T-finalised-held-session";
        let process =
            seed_session_with_live_worker(&state, thread_id, &project, session_state, false);

        let outcome =
            settle_session_without_worker(&state, thread_id, SessionSettleGround::RootFinalized)
                .unwrap();

        assert_eq!(
            outcome,
            SessionLocalSettle::Skipped("state_not_settleable"),
            "{session_state}"
        );
        assert!(
            lillux::diagnostic_process_is_live(process.pid),
            "{session_state}"
        );
        let worker = state
            .state_store
            .worker_process(&format!("worker-{thread_id}"))
            .unwrap()
            .unwrap();
        assert_eq!(worker.state, WorkerProcessState::Live, "{session_state}");
        assert_eq!(worker.cleanup_state, "owned", "{session_state}");
        let session = state
            .state_store
            .dedicated_session(thread_id)
            .unwrap()
            .unwrap();
        assert_eq!(session.state, session_state);
        let profile = state
            .state_store
            .credential_profile(&format!("profile-{thread_id}"))
            .unwrap()
            .unwrap();
        assert_eq!(
            profile.lock_owner.as_deref(),
            Some(format!("worker-{thread_id}").as_str()),
            "{session_state}"
        );
        lillux::child_group::signal_group(process.pid, lillux::child_group::GroupSignal::Kill);
        process.reaper.join().unwrap();
    }
}

/// A worker whose retirement cannot be proved is fenced as unproved and the
/// session keeps its credential lock; it is not terminalised.
#[cfg(target_os = "linux")]
#[test]
fn a_finalised_root_fences_an_unprovable_worker_and_keeps_the_lock() {
    use ryeos_app::dedicated_session_service::{
        SessionLocalSettle, SessionSettleGround, settle_session_without_worker,
    };
    let (_tmpdir, _state_owner, state) = build_test_state();
    let projects = tempfile::tempdir().unwrap();
    let project = session_test_project(projects.path());
    let thread_id = "T-finalised-unproved-worker";
    let process = seed_session_with_live_worker(&state, thread_id, &project, "idle", true);

    let outcome =
        settle_session_without_worker(&state, thread_id, SessionSettleGround::RootFinalized)
            .unwrap();

    assert_eq!(outcome, SessionLocalSettle::WorkerFenced);
    assert!(
        lillux::diagnostic_process_is_live(process.pid),
        "no signal goes through a foreign-namespace identity"
    );
    let worker = state
        .state_store
        .worker_process(&format!("worker-{thread_id}"))
        .unwrap()
        .unwrap();
    assert_eq!(worker.state, WorkerProcessState::Dead);
    assert_eq!(worker.cleanup_state, "unproved");
    let session = state
        .state_store
        .dedicated_session(thread_id)
        .unwrap()
        .unwrap();
    assert_eq!(session.state, "outcome_unknown");
    let profile = state
        .state_store
        .credential_profile(&format!("profile-{thread_id}"))
        .unwrap()
        .unwrap();
    assert_eq!(
        profile.lock_owner.as_deref(),
        Some(format!("worker-{thread_id}").as_str())
    );
    lillux::child_group::signal_group(process.pid, lillux::child_group::GroupSignal::Kill);
    process.reaper.join().unwrap();
}
