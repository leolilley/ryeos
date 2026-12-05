#![cfg(target_os = "linux")]

const TEST_PURPOSE: lillux::TempPurpose = lillux::TempPurpose::new("test");

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt as _;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ryeos_external_execution_contract::guest_supervisor_descriptors::{
    SUPERVISOR_BOOTSTRAP_FD, SUPERVISOR_CANDIDATE_RUNTIME_FD, SUPERVISOR_CONTENT_RECORD_FD_BASE,
    SUPERVISOR_LAUNCHER_FD, SUPERVISOR_PRIVATE_PARENT_FD, SUPERVISOR_RUNTIME_MOUNT_FD_BASE,
    SUPERVISOR_STATE_ROOT_FD,
};
use ryeos_state::external_execution::ExecutionChannelBinding;
use ryeos_state::external_execution::admission::{
    AdmittedExternalCandidateProgram, ExternalCandidateProcFilesystem,
    ExternalCandidateRequirement, ExternalCandidateRuntimeRecipe, PROTOCOL,
};
use ryeos_state::external_execution::encode_channel_public_key;
use ryeos_state::external_execution::guest_journal::PreparedGuestJournal;
use ryeos_state::external_execution::supervisor_journal::PreparedExternalSupervisorJournal;
use ryeos_state::external_execution::transport::{
    EXTERNAL_CHANNEL_ROUTE_CONTRACT, ExternalControllerTransportContract,
    ExternalSupervisorBootstrap, MAX_EXTERNAL_SUPERVISOR_BOOTSTRAP_BYTES,
    external_tls_root_bundle_digest,
};

fn request() -> lillux::SubprocessRequest {
    lillux::SubprocessRequest {
        cmd: env!("CARGO_BIN_EXE_ryeos-external-candidate-supervisor").into(),
        argv0: None,
        args: Vec::new(),
        cwd: None,
        envs: Vec::new(),
        stdin_data: None,
        timeout: 10.0,
        limits: None,
        inherited_fds: Vec::new(),
        inherited_fd_mappings: Vec::new(),
        supervised_status: None,
    }
}

fn run_with_bootstrap(
    bootstrap: &lillux::InheritedDescriptorAuthority,
) -> lillux::SubprocessResult {
    let mut request = request();
    bootstrap
        .bind_to_subprocess_request(&mut request, SUPERVISOR_BOOTSTRAP_FD)
        .unwrap();
    lillux::run(request)
}

fn bind_directory(
    request: &mut lillux::SubprocessRequest,
    directory: &lillux::PinnedDirectory,
    target_fd: u32,
) {
    directory
        .inherited_descriptor_authority()
        .unwrap()
        .bind_to_subprocess_request(request, target_fd)
        .unwrap();
}

fn bootstrap() -> ExternalSupervisorBootstrap {
    let roots = vec![STANDARD.encode(b"bounded executable-boundary root")];
    let recipe = ExternalCandidateRuntimeRecipe {
        schema: 2,
        runtime_mount_destination: "/runtime".into(),
        executable_relative_path: "bin/codex".into(),
        argv0: "codex".into(),
        arguments: vec!["exec-server".into(), "--listen".into(), "stdio".into()],
        cwd: "/workspace".into(),
        environment: BTreeMap::new(),
        max_stdout_bytes: 1024 * 1024,
        max_stderr_bytes: 1024 * 1024,
        proc_filesystem: ExternalCandidateProcFilesystem::PidNamespaceNested,
        contain_process_group: false,
        nested_sandbox: true,
    };
    let runtime_recipe_digest = recipe.digest().unwrap();
    let guest_inputs = ryeos_external_execution_contract::ExternalGuestInputProjection {
        workspace_view: ryeos_external_execution_contract::GuestWorkspaceView::FullSnapshot,
        schema: ryeos_external_execution_contract::EXTERNAL_GUEST_INPUT_PROJECTION_SCHEMA,
        base_snapshot: ryeos_external_execution_contract::GuestBaseSnapshotInput {
            descriptor: 55,
            snapshot_hash: "c".repeat(64),
            closure_digest: "5".repeat(64),
            object_count: 3,
            blob_count: 1,
            total_bytes: 1,
        },
        workspace_outputs: None,
        inputs: vec![ryeos_external_execution_contract::GuestMountInput {
            role: ryeos_external_execution_contract::GuestMountRole::Product,
            authority_id: "runtime".into(),
            descriptor: 64,
            destination: "/runtime".into(),
            kind: ryeos_external_execution_contract::GuestMountKind::Directory,
            access: ryeos_external_execution_contract::GuestMountAccess::ReadOnly,
            normalized_mode: None,
            content_authority:
                ryeos_external_execution_contract::GuestMountContentAuthority::ProductManifest {
                    manifest_kind:
                        ryeos_external_execution_contract::GuestProductManifestKind::Content,
                    manifest_hash: "e".repeat(64),
                    manifest_descriptor: 65,
                    manifest_bytes: 256,
                },
            bytes: 1,
        }],
        executable_search: vec!["/runtime/bin".into()],
        environment: BTreeMap::new(),
    };
    let guest_input_identity = guest_inputs.identity_digest().unwrap();
    let requirement = ExternalCandidateRequirement {
        schema: 7,
        required_lifecycle_capabilities: Default::default(),
        protocol: PROTOCOL.into(),
        connector_protocol:
            ryeos_state::external_execution::admission::CONNECTOR_PROTOCOL.into(),
        execution_route: ryeos_state::external_execution::admission::ExternalCandidateExecutionRoute::ConnectorOnly,
        provider_declaration_id: "codex-hosted".into(),
        provider_configuration_destination: "environments.toml".into(),
        runtime_product_declaration_id: "runtime".into(),
        runtime_authority: ryeos_state::external_execution::admission::ExternalCandidateRuntimeAuthority::CapturedProduct,
        runtime_recipe: recipe,
    };
    let qualification_use =
        ryeos_state::external_execution::admission::test_support::fixture_qualification_use(
            &requirement,
        )
        .unwrap();
    ExternalSupervisorBootstrap {
        schema: ryeos_state::external_execution::transport::EXTERNAL_SUPERVISOR_HTTP_BOOTSTRAP_SCHEMA,
        controller: ExternalControllerTransportContract {
            schema: 3,
            network_inputs:
                ryeos_state::external_execution::transport::ExternalNetworkInputPolicy {
                    resolver:
                        ryeos_state::external_execution::transport::ExternalNetworkInputSelection {
                            source: "/etc/resolv.conf".into(),
                            max_bytes: 64 * 1024,
                            required: true,
                        },
                    hosts:
                        ryeos_state::external_execution::transport::ExternalNetworkInputSelection {
                            source: "/etc/hosts".into(),
                            max_bytes: 64 * 1024,
                            required: true,
                        },
                },
            https_origin: "https://controller.invalid".into(),
            route_contract: EXTERNAL_CHANNEL_ROUTE_CONTRACT.into(),
            tls_root_bundle_digest: external_tls_root_bundle_digest(&roots).unwrap(),
            connect_timeout_ms: 1_000,
            request_timeout_ms: 2_000,
            maximum_response_bytes: 64 * 1024,
            max_clock_skew_ms: None,
        }.into(),
        tls_root_certificates_der_base64: roots,
        placement_thread_id: "T-executable-boundary".into(),
        occurrence_id: "occurrence-executable-boundary".into(),
        allocation_request_digest: "a".repeat(64),
        admitted_capsule_hash: "b".repeat(64),
        base_snapshot_hash: "c".repeat(64),
        execution_binding_hash: "d".repeat(64),
        supervisor_runtime_hash: "e".repeat(64),
        launcher_artifact_hash: "4".repeat(64),
        candidate_program: AdmittedExternalCandidateProgram {
            requirement,
            qualification_use,
            runtime_manifest_kind: ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND.into(),
            runtime_manifest_hash: "e".repeat(64),
            runtime_source: ryeos_state::external_execution::admission::ExternalCandidateRuntimeSource::CapturedProduct { witness_hash: "1".repeat(64) },
            qualification_attestation_hash: "2".repeat(64),
            selection_identity_digest: "3".repeat(64),
            runtime_recipe_digest,
            placement: ryeos_state::external_execution::admission::ExternalProgramPlacement {
                workload_class: "fixture.workload".into(),
                lease: Vec::new(),
                guest: Vec::new(),
                ready_timeout_ms: 60_000,
            },
        }
        .into(),
        guest_input_identity,
        guest_inputs,
        owner_public_key: encode_channel_public_key(
            &lillux::crypto::Ed25519SigningKey::from_seed(&[51; 32]).public_key(),
        )
        .unwrap(),
        bootstrap_capability: STANDARD.encode([7_u8; 32]),
        attachment_deadline_ms: lillux::time::timestamp_millis() + 60_000,
        execution_timeout_seconds: 30,
        post_execution_timeout_seconds: 30,
        candidate_export_max_bytes: 1024 * 1024,
        channel_max_bytes: 2 * 1024 * 1024,
        native_journal: ryeos_state::external_execution::transport::ExternalSupervisorNativeEnvelope {
            storage_bytes: 67_108_864,
            allocator_steps: 2_000_000_000,
            connections: 16,
            operation_millis: 4_860_000,
            cleanup_millis: 120_000,
            cleanup_steps: 3_000_000,
        },
        report_capabilities: false,
    }
}

#[test]
fn missing_bootstrap_descriptor_fails_closed() {
    let result = lillux::run(request());
    assert!(!result.success);
    assert_eq!(result.exit_code, 126, "{}", result.stderr);
    assert!(
        result
            .stderr
            .contains("ryeos-external-candidate-supervisor")
    );
}

#[test]
fn unsealed_bootstrap_descriptor_fails_closed() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("bootstrap.json");
    std::fs::write(&path, bootstrap().canonical_bytes().unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let directory = lillux::PinnedDirectory::open(root.path()).unwrap().unwrap();
    let document = directory
        .open_inherited_regular(OsStr::new("bootstrap.json"), false)
        .unwrap()
        .unwrap();

    let result = run_with_bootstrap(&document);
    assert!(!result.success);
    assert_eq!(result.exit_code, 126);
    assert!(result.stderr.contains("not sealed"), "{}", result.stderr);
}

#[test]
fn oversized_bootstrap_descriptor_fails_closed() {
    let bytes = vec![b'x'; MAX_EXTERNAL_SUPERVISOR_BOOTSTRAP_BYTES + 1];
    let document = lillux::sealed_memfd(c"external-supervisor-oversized", &bytes).unwrap();

    let result = run_with_bootstrap(&document);
    assert!(!result.success);
    assert_eq!(result.exit_code, 126);
    assert!(result.stderr.contains("exceeds"), "{}", result.stderr);
}

#[test]
fn noncanonical_bootstrap_descriptor_fails_closed() {
    let mut bytes = bootstrap().canonical_bytes().unwrap();
    bytes.insert(0, b' ');
    let document = lillux::sealed_memfd(c"external-supervisor-noncanonical", &bytes).unwrap();

    let result = run_with_bootstrap(&document);
    assert!(!result.success);
    assert_eq!(result.exit_code, 126);
    assert!(result.stderr.contains("not canonical"), "{}", result.stderr);
}

#[test]
fn canonical_bootstrap_without_sealed_launch_record_fails_closed() {
    let document = lillux::sealed_memfd(
        c"external-supervisor-canonical",
        &bootstrap().canonical_bytes().unwrap(),
    )
    .unwrap();

    let result = run_with_bootstrap(&document);
    assert!(!result.success);
    assert_eq!(result.exit_code, 126, "{}", result.stderr);
    assert!(
        result
            .stderr
            .contains("sealed input descriptor is not a live inherited descriptor"),
        "expected missing sealed mounted launch record: {}",
        result.stderr
    );
    assert!(!result.stderr.contains("bootstrap is not canonical"));
}

#[test]
fn fixed_source_descriptors_cannot_start_mounted_supervisor() {
    let root = tempfile::tempdir().unwrap();
    let state_path = root.path().join("state");
    let candidate_path = root.path().join("candidate");
    let private_path = root.path().join("private");
    let runtime_path = root.path().join("runtime");
    for path in [&state_path, &candidate_path, &private_path, &runtime_path] {
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::create_dir(runtime_path.join("bin")).unwrap();
    std::fs::write(runtime_path.join("bin/codex"), b"runtime artifact").unwrap();

    let marker = root.path().join("launcher-contacted");
    let launcher_path = root.path().join("launcher");
    std::fs::write(
        &launcher_path,
        format!("#!/bin/sh\ntouch '{}'\nexit 99\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&launcher_path, std::fs::Permissions::from_mode(0o700)).unwrap();

    let state = lillux::PinnedDirectory::open(&state_path).unwrap().unwrap();
    let candidate = lillux::PinnedDirectory::open(&candidate_path)
        .unwrap()
        .unwrap();
    let private = lillux::PinnedDirectory::open(&private_path)
        .unwrap()
        .unwrap();
    let runtime = lillux::PinnedDirectory::open(&runtime_path)
        .unwrap()
        .unwrap();
    let launcher_parent = lillux::PinnedDirectory::open(root.path()).unwrap().unwrap();
    let launcher = launcher_parent
        .open_inherited_regular(OsStr::new("launcher"), false)
        .unwrap()
        .unwrap();

    let mut admitted = bootstrap();
    admitted.launcher_artifact_hash = launcher
        .digest_regular_file_stable_exact(&launcher.regular_file_observation().unwrap())
        .unwrap();
    let runtime_manifest = ryeos_state::observe_external_content_tree_exact(&runtime).unwrap();
    let runtime_manifest_bytes =
        lillux::canonical_json(&serde_json::to_value(&runtime_manifest).unwrap())
            .unwrap()
            .into_bytes();
    let runtime_manifest_document = lillux::sealed_memfd(
        c"external-supervisor-runtime-manifest",
        &runtime_manifest_bytes,
    )
    .unwrap();
    admitted
        .candidate_program
        .worker_mut()
        .unwrap()
        .runtime_manifest_hash = lillux::sha256_hex(&runtime_manifest_bytes);
    admitted.supervisor_runtime_hash = admitted
        .candidate_program
        .runtime_manifest_hash()
        .unwrap()
        .to_owned();
    admitted.guest_inputs.inputs[0].content_authority =
        ryeos_external_execution_contract::GuestMountContentAuthority::ProductManifest {
            manifest_kind: ryeos_external_execution_contract::GuestProductManifestKind::Content,
            manifest_hash: admitted
                .candidate_program
                .runtime_manifest_hash()
                .unwrap()
                .to_owned(),
            manifest_descriptor: 65,
            manifest_bytes: runtime_manifest_bytes.len() as u64,
        };
    admitted.guest_inputs.inputs[0].bytes = runtime_manifest.total_bytes;
    admitted.guest_input_identity = admitted.guest_inputs.identity_digest().unwrap();

    let outer = state.create_child(OsStr::new("outer"), 0o700).unwrap();
    let guest = state.create_child(OsStr::new("guest"), 0o700).unwrap();
    let retained_bootstrap = serde_json::from_slice(&admitted.canonical_bytes().unwrap()).unwrap();
    // The journals live on this thread's shared native test host, which is
    // released before the supervisor executable is spawned.
    let host = ryeos_state::test_support::shared_test_host();
    let prepared = PreparedExternalSupervisorJournal::create(
        outer,
        retained_bootstrap,
        ryeos_state::external_execution::transport::ExternalCapturedNetworkInputs::from_bytes(
            &admitted.controller.http().unwrap().network_inputs,
            b"nameserver 127.0.0.1\n",
            b"127.0.0.1 localhost\n",
        )
        .unwrap(),
        lillux::crypto::Ed25519SigningKey::generate(),
        host.factory(),
        host.destination(),
        &ryeos_state::external_execution::native_journal::testing::census(&host),
    )
    .unwrap();
    let store_identity = prepared.store_identity().clone();
    let issued_at_ms = lillux::time::timestamp_millis();
    let binding = ExecutionChannelBinding {
        schema: ryeos_state::external_execution::EXECUTION_CHANNEL_BINDING_SCHEMA,
        execution_mode:
            ryeos_external_execution_contract::ExternalExecutionMode::StructuredSession {},
        placement_thread_id: admitted.placement_thread_id.clone(),
        allocation_request_digest: admitted.allocation_request_digest.clone(),
        occurrence_id: admitted.occurrence_id.clone(),
        admitted_capsule_hash: admitted.admitted_capsule_hash.clone(),
        base_snapshot_hash: admitted.base_snapshot_hash.clone(),
        execution_binding_hash: admitted.execution_binding_hash.clone(),
        supervisor_runtime_hash: admitted.supervisor_runtime_hash.clone(),
        candidate_program_digest: admitted.candidate_program.digest().unwrap(),
        channel_nonce: "f".repeat(64),
        owner_public_key: admitted.owner_public_key.clone(),
        supervisor_public_key: encode_channel_public_key(
            &prepared.supervisor_signing_key().public_key(),
        )
        .unwrap(),
        issued_at_ms,
        execution_deadline_ms: issued_at_ms + 30_000,
        expires_at_ms: issued_at_ms + 60_000,
        candidate_export_max_bytes: admitted.candidate_export_max_bytes,
        max_frames: admitted.binding_max_frames().unwrap(),
        max_bytes: admitted.channel_max_bytes,
    };
    let attached = prepared.record_binding(binding.clone()).unwrap();
    let authority_root = tempfile::tempdir().unwrap();
    let authority_db = ryeos_state::test_support::TestState::open(
        authority_root.path(),
        std::sync::Arc::new(ryeos_state::TrustStore::new()),
    )
    .unwrap();
    let authority = authority_db.pinned_authority().unwrap();
    drop(authority_db);
    let launch_digest = "7".repeat(64);
    let reservation = PreparedGuestJournal::reserve(
        guest,
        &authority,
        &launch_digest,
        binding.clone(),
        ryeos_state::external_execution::guest_window::GuestChannelWindow::starting_now_for_single_clock_harness(&binding).unwrap(),
        host.factory(),
        host.destination())
    .unwrap();
    let launch = attached
        .begin_launch(
            reservation.store_identity().clone(),
            &launch_digest,
            &launch_digest,
            &admitted.launcher_artifact_hash,
        )
        .unwrap();
    let _expected_binding_digest = launch.binding().digest().unwrap();
    ryeos_state::external_execution::native_journal::testing::retire(&host, launch.close());
    drop(reservation);
    ryeos_state::test_support::release_shared_test_host(host);

    let anchor = serde_json::json!({
        "schema": 1,
        "state_root_identity": state.identity().unwrap(),
        "outer_store_identity": store_identity,
        "native_journal": admitted.native_journal,
    });
    let anchor = lillux::canonical_json(&anchor).unwrap().into_bytes();
    state
        .atomic_write_if_same(
            OsStr::new("supervisor-state.json"),
            None,
            &anchor,
            0o600,
            TEST_PURPOSE,
        )
        .unwrap();

    let bootstrap_document = lillux::sealed_memfd(
        c"external-supervisor-recovery",
        &admitted.canonical_bytes().unwrap(),
    )
    .unwrap();
    let mut child = request();
    bootstrap_document
        .bind_to_subprocess_request(&mut child, SUPERVISOR_BOOTSTRAP_FD)
        .unwrap();
    bind_directory(&mut child, &state, SUPERVISOR_STATE_ROOT_FD);
    bind_directory(&mut child, &candidate, SUPERVISOR_CANDIDATE_RUNTIME_FD);
    bind_directory(&mut child, &private, SUPERVISOR_PRIVATE_PARENT_FD);
    launcher
        .bind_to_subprocess_request(&mut child, SUPERVISOR_LAUNCHER_FD)
        .unwrap();
    bind_directory(&mut child, &runtime, SUPERVISOR_RUNTIME_MOUNT_FD_BASE);
    runtime_manifest_document
        .bind_to_subprocess_request(&mut child, SUPERVISOR_CONTENT_RECORD_FD_BASE)
        .unwrap();

    let result = lillux::run(child);
    assert!(!result.success);
    assert_eq!(result.exit_code, 126, "{}", result.stderr);
    assert!(
        result
            .stderr
            .contains("sealed input descriptor is not a live inherited descriptor"),
        "fixed source FDs were not refused at mounted launch admission: {}",
        result.stderr
    );
    assert!(result.stdout.trim().is_empty());
    assert!(
        !marker.exists(),
        "refused launch contacted the candidate launcher"
    );
}
