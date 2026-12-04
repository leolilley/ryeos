//! Thin protocol adapter for Lillux's native Linux confinement primitive.
//!
//! RyeOS owns the signed plan and descriptor roles. Lillux owns every raw OS
//! operation. This crate only validates and translates between those typed
//! contracts; it does not discover paths, tools, projects, or policy.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::path::PathBuf;

use ryeos_isolation_protocol::{
    AdapterInspectionRequest, AdapterInspectionResponse, AdapterLaunchLifecycle,
    AdapterLaunchRequest, AdapterWorkspaceRequest, AdapterWorkspaceResponse,
    ISOLATION_APPLIED_LAUNCH_STATUS_SCHEMA, ISOLATION_TARGET_NOT_EXECUTED_STATUS_SCHEMA,
    IsolationAdapterProtocolVersion, IsolationAuthorityPurpose, IsolationCapability,
    IsolationDiagnostic, IsolationDiagnosticCode, IsolationMountAccess, IsolationNetwork,
    IsolationTargetTriple, LauncherRefusalDocument, LoopbackListenerTransferReceipt,
    MAX_NOT_EXECUTED_DIAGNOSTIC_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    MAX_WORKSPACE_MUTATIONS, MAX_WORKSPACE_RESPONSE_BYTES, MAX_WORKSPACE_VIEW_RECEIPT_BYTES,
    WorkspaceLifecycleOperation, WorkspaceMutation, WorkspaceMutationKind,
    WorkspaceUnrepresentableReason, WorkspaceViewTransferReceipt, from_json_slice_strict,
};

const BACKEND_ID: &str = "linux-lillux";
const ADAPTER_BUILD: &str = env!("CARGO_PKG_VERSION");
// A dedicated child bounds its local transfer wait. The invoking parent owns
// the original operation-wide deadline, including launch/reap/settlement.
const WORKSPACE_TRANSFER_ENTRY_TIMEOUT: lillux::time::Duration =
    lillux::time::Duration::from_secs(30);

fn main() {
    let mut arguments = std::env::args_os();
    let _program = arguments.next();
    let Some(operation) = arguments.next() else {
        fail("missing adapter operation");
    };
    let Some(request_fd) = arguments.next() else {
        fail("missing request descriptor");
    };
    if arguments.next().is_some() {
        fail("unexpected adapter argument");
    }
    let request_fd = parse_descriptor(&request_fd).unwrap_or_else(|error| fail(&error));
    match operation.to_str() {
        Some("inspect") => match inspect(request_fd) {
            Ok(response) => write_json_response(&response, MAX_RESPONSE_BYTES),
            Err(error) => fail(&error),
        },
        Some("workspace") => match workspace(request_fd) {
            Ok(response) => write_json_response(&response, MAX_WORKSPACE_RESPONSE_BYTES),
            Err(WorkspaceFailure::Placeholder(refusal)) => emit_workspace_refusal(&refusal),
            Err(WorkspaceFailure::Other(error)) => fail(&error),
        },
        Some("launch") => launch(request_fd),
        _ => fail("unsupported adapter operation"),
    }
}

fn inspect(request_fd: u32) -> Result<AdapterInspectionResponse, String> {
    let request: AdapterInspectionRequest = read_request(request_fd)?;
    request
        .validate()
        .map_err(|error| format!("invalid inspection request: {error}"))?;
    if request.backend_id != BACKEND_ID {
        return Err(format!(
            "inspection requested backend {}, adapter implements {BACKEND_ID}",
            request.backend_id
        ));
    }
    if request.target != host_target()? {
        return Err("inspection target does not match this adapter build".to_string());
    }
    if !request.artifacts.is_empty() {
        return Err("the self-contained Lillux adapter accepts no external artifacts".to_string());
    }
    let inspection = lillux::inspect_linux_sandbox()?;
    if inspection.aggregate_resource_isolation {
        return Err(
            "adapter build unexpectedly claims unconfigured aggregate resource isolation"
                .to_string(),
        );
    }
    let response = AdapterInspectionResponse {
        protocol: IsolationAdapterProtocolVersion::Current,
        adapter_build: ADAPTER_BUILD.to_string(),
        effective_capabilities: supported_capabilities(&inspection),
        artifacts: BTreeMap::new(),
    };
    response
        .validate()
        .map_err(|error| format!("invalid inspection response: {error}"))?;
    Ok(response)
}

/// Complete actual inherited companions, including the sealed caller request
/// and actual adapter stdio. Coordinates are transport data, never authority.
fn terminal_companion_coordinates(
    request: &AdapterLaunchRequest,
    request_fd: u32,
) -> Result<Vec<u32>, String> {
    if request_fd <= 2 || request_fd > i32::MAX as u32 {
        return Err("sealed launch request overlaps stdio or exceeds descriptor range".into());
    }
    let mut peers = vec![0, 1, 2, request.status_fd, request.adapter_fd];
    peers.extend(request.artifacts.values().copied());
    peers.extend(
        request
            .authorities
            .iter()
            .map(|authority| authority.inherited_fd),
    );
    if let Some(fd) = request.loopback_transfer_fd {
        peers.push(fd);
    }
    if let AdapterLaunchLifecycle::AwaitAttachment {
        release_fd,
        release_keepalive_fd,
    } = request.lifecycle
    {
        peers.extend([release_fd, release_keepalive_fd]);
    }
    if let Some(roles) = request.original_namespace_occupancy {
        peers.extend([roles.window_fd, roles.clock_namespace_fd]);
    }
    if peers.contains(&request_fd) || request.native_terminal_fd == Some(request_fd) {
        return Err("sealed launch request aliases another protocol role".into());
    }
    peers.push(request_fd);
    Ok(peers)
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct NativeTerminalPublication {
    // Actual opaque native output and bounded encoded bytes remain in this
    // SAME adapter stack on every failed observation/encode/write/final check.
    observation: Option<lillux::LinuxSandboxNativeTerminalObservation>,
    frame: Option<Vec<u8>>,
    sent_bytes: Option<usize>,
    failure: Option<String>,
}

#[cfg(target_os = "linux")]
fn publish_native_terminal(
    process: &mut lillux::LinuxSandboxProcess,
    writer: &lillux::InheritedDescriptorAuthority,
    original: lillux::time::MonotonicDeadline,
    publication: &mut NativeTerminalPublication,
) -> Result<lillux::LinuxSandboxExit, String> {
    if let Some(failure) = &publication.failure {
        return Err(failure.clone());
    }
    let result = (|| {
        if publication.sent_bytes.is_some() {
            return Err("native terminal write was already observed; replay refused".to_string());
        }
        loop {
            if original.has_elapsed() {
                return Err(
                    "native terminal original deadline expired before observation".to_string(),
                );
            }
            match process.try_observe_native_terminal()? {
                Some(observation) => {
                    publication.observation = Some(observation);
                    break;
                }
                None => lillux::time::sleep(
                    lillux::time::Duration::from_millis(1).min(original.remaining()),
                ),
            }
        }
        let observation = publication
            .observation
            .as_ref()
            .ok_or("native terminal actual observation missing")?;
        publication.frame = Some(observation.encode_native_terminal_record()?);
        let frame = publication
            .frame
            .as_ref()
            .expect("actual encoded frame retained");
        let sent = writer
            .write_atomic_pipe_record_until(frame, original)
            .map_err(|error| format!("publish native terminal record: {error}"))?;
        // Cache the irreversible syscall observation BEFORE every later check.
        // Whole/partial/zero outcomes never trigger a suffix or record replay.
        publication.sent_bytes = Some(sent);
        if sent != frame.len() {
            return Err(
                "native terminal write was incomplete; publication remains uncertain".into(),
            );
        }
        if original.has_elapsed() {
            return Err(
                "native terminal record sent after original window; late result retained".into(),
            );
        }
        Ok(observation.exit())
    })();
    if let Err(failure) = &result {
        publication.failure = Some(failure.clone());
    }
    result
}

fn launch(request_fd: u32) -> ! {
    let request = match read_request::<AdapterLaunchRequest>(request_fd) {
        Ok(request) => request,
        Err(error) => fail(&error),
    };
    let status_fd = request.status_fd;
    if let Err(error) = request.validate() {
        emit_refusal(status_fd, error.to_string());
    }
    let terminal_companions = if request.native_terminal_fd.is_some() {
        Some(
            terminal_companion_coordinates(&request, request_fd)
                .unwrap_or_else(|error| emit_refusal(status_fd, error)),
        )
    } else {
        None
    };
    let native_terminal_writer = request.native_terminal_fd.map(|fd| {
        unsafe { lillux::take_inherited_descriptor_authority(fd) }
            .unwrap_or_else(|error| emit_refusal(status_fd, error))
    });
    // Consume both original roles BEFORE translation and USER/PID transition.
    // A selected handoff failure cannot enter the ordinary null branch.
    let original_parts: Option<(
        lillux::time::OccupancyLimit,
        lillux::time::Duration,
        lillux::time::MonotonicDeadline,
    )> = if let Some(roles) = request.original_namespace_occupancy {
        #[cfg(target_os = "linux")]
        {
            let adopted = unsafe {
                lillux::time::AdoptedOriginalNamespaceOccupancy::take_inherited_with_terminal_writer(
                    roles.window_fd,
                    roles.clock_namespace_fd,
                    native_terminal_writer.as_ref().unwrap_or_else(|| emit_refusal(
                        status_fd, "original occupancy lost mandatory terminal writer".into())),
                    terminal_companions.as_deref().unwrap_or_else(|| emit_refusal(
                        status_fd, "original occupancy lost complete terminal peer inventory".into())),
                )
            }
            .unwrap_or_else(|error| emit_refusal(status_fd, error));
            Some(
                adopted
                    .into_original_parts()
                    .unwrap_or_else(|error| emit_refusal(status_fd, error)),
            )
        }
        #[cfg(not(target_os = "linux"))]
        emit_refusal(
            status_fd,
            "original native occupancy handoff is unsupported on this platform".into(),
        )
    } else {
        None
    };
    // Keep the SAME adopted original expiry before consuming native parts.
    // Selected later observation cannot acquire an ordinary fresh safety clock.
    let original_contact_expiry = original_parts.as_ref().map(|(_, _, deadline)| *deadline);
    let native = match translate_launch(&request) {
        Ok(native) => native,
        Err(error) => emit_refusal(status_fd, error),
    };
    let result = if let Some((limit, cleanup, deadline)) = original_parts {
        #[cfg(target_os = "linux")]
        {
            // Existing OUTER AwaitAttachment writer is sole release authority.
            // This returns only after original watchdog ACK AND actual native
            // PID1/confinement readiness; no target status substitutes for it.
            lillux::sandbox::launch_linux_sandbox_with_original_namespace_occupancy_and_terminal_writer(
                native.clone(),
                &limit,
                cleanup,
                deadline,
                native_terminal_writer.as_ref().unwrap_or_else(|| emit_refusal(
                    status_fd, "original native launch lost terminal writer".into())),
            )
        }
        #[cfg(not(target_os = "linux"))]
        emit_refusal(
            status_fd,
            "original native occupancy is unsupported on this platform".into(),
        )
    } else if let Some(ingress) = &request.plan.loopback_ingress {
        let address = match ingress.address.parse() {
            Ok(address) => address,
            Err(error) => emit_refusal(
                status_fd,
                format!("parse admitted loopback address: {error}"),
            ),
        };
        let transfer_fd = request.loopback_transfer_fd.unwrap_or_else(|| {
            emit_refusal(status_fd, "loopback transfer descriptor missing".into())
        });
        let request_digest = canonical_digest(&request).unwrap_or_else(|error| {
            emit_refusal(
                status_fd,
                format!("commit loopback launch request: {error}"),
            )
        });
        let receipt = LoopbackListenerTransferReceipt {
            protocol: request.protocol,
            request_digest,
        };
        receipt.validate().unwrap_or_else(|error| {
            emit_refusal(
                status_fd,
                format!("invalid loopback transfer receipt: {error}"),
            )
        });
        let payload = canonical_bytes(&receipt).unwrap_or_else(|error| {
            emit_refusal(status_fd, format!("serialize loopback transfer: {error}"))
        });
        lillux::launch_linux_sandbox_with_loopback_ingress(
            native.clone(),
            address,
            transfer_fd,
            &payload,
            lillux::time::MonotonicDeadline::after(lillux::time::Duration::from_secs(30)),
        )
    } else {
        lillux::launch_linux_sandbox(native.clone())
    };
    let mut process = match result {
        Ok(process) => process,
        Err(error) => match lillux::take_launch_placeholder_refusal() {
            Some(refusal) => emit_placeholder_launch_refusal(status_fd, &refusal),
            None => emit_refusal(status_fd, error),
        },
    };
    let mount_preparation = process.mount_preparation_receipt().unwrap_or_else(|error| {
        emit_refusal(
            status_fd,
            format!("final-root mount preparation missing: {error}"),
        )
    });
    let expected_mounts = mount_preparation
        .matches_request(&native)
        .unwrap_or_else(|error| {
            emit_refusal(
                status_fd,
                format!("compare final-root mount preparation: {error}"),
            )
        });
    if mount_preparation.owned_child_pid != process.child_pid() || !expected_mounts {
        emit_refusal(
            status_fd,
            "final-root mount preparation differs from translated signed plan".into(),
        );
    }
    let target = serde_json::json!({
        "child-pid": process.child_pid(),
        "mount-preparation": mount_preparation,
    });
    let mut bytes = match serde_json::to_vec(&target) {
        Ok(bytes) => bytes,
        Err(error) => emit_refusal(status_fd, format!("serialize target status: {error}")),
    };
    bytes.push(b'\n');
    if let Err(error) = lillux::write_inherited_descriptor(status_fd, &bytes) {
        emit_refusal(status_fd, format!("publish target status: {error}"));
    }
    // PID-first attachment is mandatory: a held target cannot reach its
    // pre-exec receipt until the controller durably attaches and releases it.
    // This second document is trusted-adapter testimony from Lillux's private
    // child pipe, never target stdout or stderr.
    let deadline = match original_contact_expiry {
        Some(original) => original,
        None => lillux::time::MonotonicDeadline::after(lillux::time::Duration::from_secs(3600)),
    };
    let receipt = loop {
        if deadline.has_elapsed() {
            emit_refusal(
                status_fd,
                "applied-launch receipt exceeded adapter safety deadline".into(),
            );
        }
        match process.try_observe_applied_launch() {
            Ok(Some(receipt)) => break receipt,
            Ok(None) => lillux::time::sleep(match original_contact_expiry {
                Some(_) => lillux::time::Duration::from_millis(1).min(deadline.remaining()),
                None => lillux::time::Duration::from_millis(1),
            }),
            Err(error) => emit_refusal(
                status_fd,
                format!("applied-launch receipt refused: {error}"),
            ),
        }
    };
    let exact_request = match receipt.matches_request(&native) {
        Ok(exact) => exact,
        Err(error) => emit_refusal(
            status_fd,
            format!("compare applied-launch receipt: {error}"),
        ),
    };
    if !applied_receipt_matches_held(
        &receipt,
        &mount_preparation,
        process.child_pid(),
        exact_request,
    ) {
        emit_refusal(
            status_fd,
            "applied-launch receipt or post-release mounts differ from translated signed plan"
                .into(),
        );
    }
    let mut receipt_line = match serde_json::to_vec(&serde_json::json!({
        "schema": ISOLATION_APPLIED_LAUNCH_STATUS_SCHEMA,
        "applied-launch": receipt,
    })) {
        Ok(bytes) => bytes,
        Err(error) => emit_refusal(
            status_fd,
            format!("serialize applied-launch receipt: {error}"),
        ),
    };
    receipt_line.push(b'\n');
    if let Err(error) = lillux::write_inherited_descriptor(status_fd, &receipt_line) {
        emit_refusal(
            status_fd,
            format!("publish applied-launch receipt: {error}"),
        );
    }
    // The applied-launch receipt is written immediately before execve. Read
    // Lillux's close-on-exec launch-failure channel before closing the fence:
    // only a decoded record is "not executed" and becomes a third document.
    // EOF (executed, or killed before writing), an expired deadline or an
    // observation error writes nothing, and the terminal status decides.
    if let Ok(lillux::LinuxSandboxExecOutcome::NotExecuted(failure)) = process.observe_exec_outcome(
        lillux::time::MonotonicDeadline::after(lillux::time::Duration::from_secs(30)),
    ) {
        let document = not_executed_document(
            failure.stage().as_str(),
            failure.errno(),
            failure.diagnostic(),
        );
        let mut line = match serde_json::to_vec(&document) {
            Ok(bytes) => bytes,
            Err(error) => fail(&format!("serialize not-executed status: {error}")),
        };
        line.push(b'\n');
        if let Err(error) = lillux::write_inherited_descriptor(status_fd, &line) {
            fail(&format!("publish not-executed status: {error}"));
        }
    }
    // SAFETY: the launcher alone owns this inherited status coordinate. It
    // has no Rust owner, and Lillux's target closes it before untrusted exec.
    // Closing now gives the parent an exact two-document EOF fence while the
    // target remains under this adapter's process ownership.
    let status_owner = match unsafe { lillux::take_inherited_descriptor_authority(status_fd) } {
        Ok(owner) => owner,
        Err(error) => fail(&format!("retire applied-launch status descriptor: {error}")),
    };
    drop(status_owner);
    if let Some(writer) = native_terminal_writer {
        #[cfg(target_os = "linux")]
        {
            let original = original_contact_expiry.unwrap_or_else(|| {
                fail("selected native terminal writer lost its original expiry")
            });
            let mut publication = NativeTerminalPublication::default();
            match publish_native_terminal(&mut process, &writer, original, &mut publication) {
                Ok(status) => {
                    // Whole publication follows actual exclusive native/helper
                    // reap. Close writer BEFORE outer adapter exits; receiver
                    // collects while this publisher is alive, never an EOF cycle.
                    drop(writer);
                    lillux::exit_with_linux_sandbox_status(status)
                }
                Err(error) => {
                    // Actual observation/bytes/count/failure remain on this
                    // stack until invocation death. Existing refusal/cancellation
                    // may race negative delivery; no applied-success fabrication
                    // or guarantee of transient custody after consumption.
                    fail(&error)
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        fail("native terminal publication requires Linux")
    } else {
        match process.wait() {
            Ok(status) => lillux::exit_with_linux_sandbox_status(status),
            Err(error) => fail(&error),
        }
    }
}

/// The third status document: Lillux's stage and errno, and its diagnostic
/// with control characters replaced and cut to the protocol's bound.
fn not_executed_document(stage: &str, errno: u32, diagnostic: &str) -> serde_json::Value {
    let mut diagnostic: String = diagnostic
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    if diagnostic.len() > MAX_NOT_EXECUTED_DIAGNOSTIC_BYTES {
        let mut end = MAX_NOT_EXECUTED_DIAGNOSTIC_BYTES;
        while !diagnostic.is_char_boundary(end) {
            end -= 1;
        }
        diagnostic.truncate(end);
    }
    serde_json::json!({
        "schema": ISOLATION_TARGET_NOT_EXECUTED_STATUS_SCHEMA,
        "not-executed": {
            "stage": stage,
            "errno": errno,
            "diagnostic": diagnostic,
        },
    })
}

fn applied_receipt_matches_held(
    receipt: &lillux::LinuxSandboxAppliedLaunchReceipt,
    held: &lillux::LinuxSandboxMountPreparationReceipt,
    child_pid: u32,
    exact_request: bool,
) -> bool {
    exact_request
        && held.owned_child_pid == child_pid
        && receipt.owned_child_pid == child_pid
        && receipt.matches_post_release_mounts(&lillux::LinuxSandboxMountPreparationCommitments {
            schema: held.schema,
            mount_count: held.mount_count,
            destination_access_sha256: held.destination_access_sha256,
        })
}

fn translate_launch(request: &AdapterLaunchRequest) -> Result<lillux::LinuxSandboxRequest, String> {
    let required = request
        .validate()
        .map_err(|error| format!("invalid launch request: {error}"))?;
    if !request.artifacts.is_empty() {
        return Err("the self-contained Lillux adapter accepts no external artifacts".to_string());
    }
    lillux::validate_current_executable_descriptor(request.adapter_fd)?;
    // Backend selection already ran the real kernel probe through `inspect`.
    // Launch translates against the same fixed Lillux contract and lets each
    // namespace/mount/seccomp operation fail closed; it must not create a
    // second throwaway sandbox for every target process.
    let supported =
        supported_capabilities(&lillux::LinuxSandboxInspection::declared_native_contract());
    let missing = required.difference(&supported).collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(format!(
            "native Lillux backend lacks capabilities {missing:?}"
        ));
    }
    let authorities = request
        .authorities
        .iter()
        .map(|authority| (authority.id.clone(), authority))
        .collect::<BTreeMap<_, _>>();
    let target_mount = request
        .plan
        .mounts
        .iter()
        .find(|mount| mount.source == request.plan.target.executable)
        .ok_or_else(|| "target executable has no mount".to_string())?;
    let mounts = request
        .plan
        .mounts
        .iter()
        .map(|mount| {
            let authority = authorities
                .get(&mount.source)
                .ok_or_else(|| "mount authority disappeared after validation".to_string())?;
            Ok(lillux::LinuxSandboxMount {
                source_fd: authority.inherited_fd,
                destination: PathBuf::from(mount.destination.as_str()),
                access: match mount.access {
                    IsolationMountAccess::ReadOnly => lillux::LinuxSandboxMountAccess::ReadOnly,
                    IsolationMountAccess::Writable => lillux::LinuxSandboxMountAccess::Writable,
                },
                layer: mount.layer,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let overlay = request
        .plan
        .project_workspace
        .as_ref()
        .map(|workspace| {
            let view = authorities
                .get(&workspace.view)
                .ok_or_else(|| "workspace view authority disappeared".to_string())?;
            // SAFETY: validated descriptor roles are unique, and this dedicated
            // adapter consumes each inherited template exactly once.
            let template = unsafe {
                lillux::LinuxOverlayTemplate::take_inherited_descriptor(view.inherited_fd)
            }?;
            if canonical_digest(
                &template
                    .inherited_authority()
                    .directory_identity()
                    .map_err(|error| error.to_string())?,
            )? != workspace.view_descriptor_identity
            {
                return Err(
                    "workspace view descriptor differs from the admitted identity".to_string(),
                );
            }
            Ok::<_, String>(lillux::LinuxSandboxOverlay {
                template,
                destination: PathBuf::from(workspace.destination.as_str()),
                writable_descendant_mounts: workspace
                    .writable_descendant_mounts
                    .iter()
                    .map(|mount| {
                        let source = authorities.get(&mount.source).ok_or_else(|| {
                            "workspace descendant authority disappeared".to_string()
                        })?;
                        if source.purpose != IsolationAuthorityPurpose::WorkspaceViewDescendant {
                            return Err("workspace descendant has the wrong authority role".into());
                        }
                        Ok(lillux::LinuxSandboxOverlayDescendantMount {
                            source_fd: source.inherited_fd,
                            relative_path: PathBuf::from(&mount.relative_path),
                            destination: PathBuf::from(mount.destination.as_str()),
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()?,
                declared_placeholders: workspace
                    .declared_placeholders
                    .iter()
                    .map(|relative| {
                        workspace_placeholder_destination(workspace.destination.as_str(), relative)
                    })
                    .collect::<Result<Vec<_>, String>>()?,
            })
        })
        .transpose()?;
    let target_channels = request
        .plan
        .target_channels
        .iter()
        .map(|channel| {
            let authority = authorities
                .get(&channel.source)
                .ok_or_else(|| "target-channel authority disappeared".to_string())?;
            if authority.purpose != IsolationAuthorityPurpose::TargetDuplexChannel {
                return Err("target-channel authority has the wrong purpose".to_string());
            }
            lillux::validate_connected_unix_stream_descriptor(authority.inherited_fd)?;
            Ok((authority.inherited_fd, channel.target_fd))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let sealed_payloads = request
        .plan
        .target_sealed_payloads
        .iter()
        .map(|payload| {
            let authority = authorities
                .get(&payload.source)
                .ok_or_else(|| "target sealed-payload authority disappeared".to_string())?;
            sealed_payload_binding(authority, payload.target_fd)
        })
        .collect::<Result<Vec<_>, String>>()?;
    let target_channels = merge_target_descriptors(target_channels, sealed_payloads)?;
    let character_devices = request
        .plan
        .character_devices
        .iter()
        .map(|device| {
            let authority = authorities
                .get(&device.source)
                .ok_or_else(|| "character-device authority disappeared".to_string())?;
            if authority.purpose != IsolationAuthorityPurpose::CharacterDevice {
                return Err("character-device authority has the wrong purpose".to_string());
            }
            Ok(lillux::LinuxSandboxCharacterDevice {
                source_fd: authority.inherited_fd,
                destination: PathBuf::from(device.destination.as_str()),
                access: match device.access {
                    ryeos_isolation_protocol::IsolationCharacterDeviceAccess::ReadOnly => {
                        lillux::CharacterDeviceAccess::ReadOnly
                    }
                    ryeos_isolation_protocol::IsolationCharacterDeviceAccess::ReadWrite => {
                        lillux::CharacterDeviceAccess::ReadWrite
                    }
                },
                major: device.major,
                minor: device.minor,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let lifecycle = match request.lifecycle {
        AdapterLaunchLifecycle::Run => lillux::LinuxSandboxLifecycle::Run,
        AdapterLaunchLifecycle::AwaitAttachment {
            release_fd,
            release_keepalive_fd,
        } => lillux::LinuxSandboxLifecycle::AwaitRelease {
            release_fd,
            release_keepalive_fd,
        },
    };
    Ok(lillux::LinuxSandboxRequest {
        executable: PathBuf::from(target_mount.destination.as_str()),
        argv0: OsString::from(&request.plan.target.argv0),
        arguments: request
            .plan
            .target
            .arguments
            .iter()
            .map(OsString::from)
            .collect(),
        cwd: PathBuf::from(request.plan.target.cwd.as_str()),
        environment: request
            .plan
            .environment
            .values
            .iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect(),
        mounts,
        fixed_parent_views: request
            .plan
            .fixed_parent_views
            .iter()
            .map(|view| lillux::LinuxSandboxFixedParentView {
                destination: PathBuf::from(view.destination.as_str()),
                denied_paths: view.denied_paths.iter().map(PathBuf::from).collect(),
                max_entries: view.limits.max_entries,
                max_depth: view.limits.max_depth,
            })
            .collect(),
        overlay,
        network: match request.plan.network {
            IsolationNetwork::Host => lillux::LinuxSandboxNetwork::Host,
            IsolationNetwork::Isolated => lillux::LinuxSandboxNetwork::Isolated,
        },
        private_tmp: request.plan.private_tmp,
        proc_filesystem: match request.plan.proc_filesystem {
            ryeos_isolation_protocol::IsolationProcFilesystem::Empty => {
                lillux::LinuxSandboxProcFilesystem::Empty
            }
            ryeos_isolation_protocol::IsolationProcFilesystem::PidNamespace => {
                lillux::LinuxSandboxProcFilesystem::PidNamespace
            }
            ryeos_isolation_protocol::IsolationProcFilesystem::PidNamespaceNested => {
                lillux::LinuxSandboxProcFilesystem::PidNamespaceNested
            }
        },
        minimal_devices: true,
        character_devices,
        target_channels,
        lifecycle,
        contain_process_group: request.plan.shared_process_group,
        nested_sandbox: request.plan.nested_sandbox,
        // Aggregate resource limits are separate from the launch owner's
        // retained whole-execution lifetime scope. Scope control authority
        // stays outside this adapter/target namespace. The current protocol
        // admits no aggregate-limit request; ordinary rlimits do not supply it.
        aggregate_limits: None,
        target_limits: request
            .plan
            .target_limits
            .map(|limits| lillux::SubprocessLimits {
                max_open_files: limits.max_open_files,
                max_address_space_bytes: limits.max_address_space_bytes,
                max_cpu_seconds: limits.max_cpu_seconds,
                max_processes: limits.max_processes,
                deny_process_creation: limits.deny_process_creation,
                max_stdout_bytes: None,
                max_stderr_bytes: None,
            }),
    })
}

/// Verify one sealed-payload authority and bind it to its exact target
/// descriptor. The source stays close-on-exec in this process; only the
/// sandbox's placement at the target coordinate survives the target's exec.
fn sealed_payload_binding(
    authority: &ryeos_isolation_protocol::IsolationAuthority,
    target_fd: u32,
) -> Result<(u32, u32), String> {
    if authority.purpose != IsolationAuthorityPurpose::TargetSealedPayload {
        return Err("target sealed-payload authority has the wrong purpose".to_string());
    }
    if target_fd <= 2 {
        return Err("target sealed payload cannot replace a standard descriptor".to_string());
    }
    lillux::sealed_secret_descriptor::validate_inherited_sealed_secret_descriptor(
        authority.inherited_fd,
    )?;
    Ok((authority.inherited_fd, target_fd))
}

/// Combine duplex-channel and sealed-payload descriptor bindings into the one
/// target-descriptor-sorted list the sandbox consumes. A target descriptor may
/// be claimed once across both kinds.
fn merge_target_descriptors(
    mut channels: Vec<(u32, u32)>,
    payloads: Vec<(u32, u32)>,
) -> Result<Vec<(u32, u32)>, String> {
    channels.extend(payloads);
    channels.sort_by_key(|(_, target)| *target);
    if channels.windows(2).any(|pair| pair[0].1 == pair[1].1) {
        return Err("a target descriptor is claimed by more than one admitted binding".to_string());
    }
    Ok(channels)
}

/// Join one declared workspace placeholder to the view destination. The
/// relative path is request data: it is re-checked here, and Lillux checks
/// the resulting destination again before creating anything.
fn workspace_placeholder_destination(destination: &str, relative: &str) -> Result<PathBuf, String> {
    let path = std::path::Path::new(relative);
    if relative.is_empty()
        || path.is_absolute()
        || relative.ends_with('/')
        || relative
            .split('/')
            .any(|component| matches!(component, "" | "." | ".."))
        || path
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return Err(format!(
            "declared workspace placeholder {relative} is not a canonical relative path"
        ));
    }
    Ok(PathBuf::from(destination).join(path))
}

/// Why a workspace operation failed: a typed overlay placeholder refusal,
/// answered with a refusal document, or anything else, answered as now.
enum WorkspaceFailure {
    Placeholder(lillux::LinuxOverlayPlaceholderRefusal),
    Other(String),
}

impl From<String> for WorkspaceFailure {
    fn from(error: String) -> Self {
        Self::Other(error)
    }
}

impl From<lillux::LinuxOverlayWorkspaceError> for WorkspaceFailure {
    fn from(error: lillux::LinuxOverlayWorkspaceError) -> Self {
        match error {
            lillux::LinuxOverlayWorkspaceError::Placeholder(refusal) => Self::Placeholder(refusal),
            lillux::LinuxOverlayWorkspaceError::Other(error) => Self::Other(error),
        }
    }
}

/// The typed refusal document of a placeholder the workspace operation
/// refused: the closed reason and the project-relative path, on stdout.
fn workspace_refusal_document(
    refusal: &lillux::LinuxOverlayPlaceholderRefusal,
) -> LauncherRefusalDocument {
    LauncherRefusalDocument {
        refused: IsolationDiagnostic {
            code: IsolationDiagnosticCode::WorkspaceRefused,
            message: refusal.to_string(),
            details: BTreeMap::from([
                (
                    ryeos_isolation_protocol::PLACEHOLDER_REFUSAL_DETAIL.to_string(),
                    refusal.reason.as_str().to_string(),
                ),
                (
                    ryeos_isolation_protocol::PLACEHOLDER_PATH_DETAIL.to_string(),
                    refusal.path.clone(),
                ),
            ]),
        },
    }
}

fn emit_workspace_refusal(refusal: &lillux::LinuxOverlayPlaceholderRefusal) -> ! {
    let bytes = serde_json::to_vec(&workspace_refusal_document(refusal))
        .unwrap_or_else(|error| fail(&format!("serialize workspace refusal: {error}")));
    if std::io::stdout().write_all(&bytes).is_err() {
        std::process::exit(1);
    }
    std::process::exit(126)
}

fn workspace(request_fd: u32) -> Result<AdapterWorkspaceResponse, WorkspaceFailure> {
    let request: AdapterWorkspaceRequest = read_request(request_fd)?;
    request
        .validate()
        .map_err(|error| format!("invalid workspace request: {error}"))?;
    if request.transfer_fd == Some(request_fd)
        || request
            .authorities
            .iter()
            .any(|authority| authority.inherited_fd == request_fd)
    {
        return Err("workspace role aliases the sealed request descriptor"
            .to_string()
            .into());
    }
    let deadline = lillux::time::MonotonicDeadline::after(WORKSPACE_TRANSFER_ENTRY_TIMEOUT);
    let sender = request
        .transfer_fd
        .map(|fd| {
            // SAFETY: the validated sealed request assigns this unique inherited
            // endpoint solely to this dedicated Create invocation.
            unsafe { lillux::take_inherited_descriptor_transfer_sender(fd) }
                .map_err(|error| error.to_string())
        })
        .transpose()?;
    let descriptor_for = |purpose| {
        request
            .authorities
            .iter()
            .find(|authority| authority.purpose == purpose)
            .map(|authority| authority.inherited_fd)
            .ok_or_else(|| "workspace request is missing an authority".to_string())
    };
    let operation = match request.operation {
        WorkspaceLifecycleOperation::Create => lillux::LinuxOverlayWorkspaceOperation::Create,
        WorkspaceLifecycleOperation::FreezeAndDiff => {
            lillux::LinuxOverlayWorkspaceOperation::Observe
        }
        WorkspaceLifecycleOperation::Destroy => lillux::LinuxOverlayWorkspaceOperation::Destroy,
    };
    let observation = lillux::operate_linux_overlay_workspace(
        descriptor_for(IsolationAuthorityPurpose::WorkspaceProject)?,
        descriptor_for(IsolationAuthorityPurpose::WorkspaceBackendState)?,
        operation,
        MAX_WORKSPACE_MUTATIONS,
        &request.declared_placeholders,
    )?;
    let template = if request.operation == WorkspaceLifecycleOperation::Create {
        Some(lillux::create_linux_overlay_template(
            descriptor_for(IsolationAuthorityPurpose::WorkspaceProject)?,
            descriptor_for(IsolationAuthorityPurpose::WorkspaceBackendState)?,
        )?)
    } else {
        None
    };
    let view_descriptor_identity = template
        .as_ref()
        .map(|template| {
            canonical_digest(
                &template
                    .inherited_authority()
                    .directory_identity()
                    .map_err(|error| error.to_string())?,
            )
        })
        .transpose()?;
    let mutations = observation
        .mutations
        .into_iter()
        .map(workspace_mutation)
        .collect::<Vec<_>>();
    let mut pinned_root_identities = BTreeMap::new();
    pinned_root_identities.insert("project".to_string(), observation.project_identity.clone());
    pinned_root_identities.insert(
        "backend_state".to_string(),
        observation.state_identity.clone(),
    );
    let mut response = AdapterWorkspaceResponse {
        protocol: IsolationAdapterProtocolVersion::Current,
        operation: request.operation,
        workspace_id: request.workspace_id.clone(),
        launch_owner: request.launch_owner.clone(),
        backend_id: BACKEND_ID.to_string(),
        backend_version: ADAPTER_BUILD.to_string(),
        mount_identity: request.mount_identity.clone(),
        view_descriptor_identity,
        pinned_root_identities,
        mutation_content_root: observation.mutation_content_root,
        mutations,
        destroyed: request.operation == WorkspaceLifecycleOperation::Destroy,
    };
    if request.operation == WorkspaceLifecycleOperation::Create {
        response.mount_identity = Some(canonical_digest(
            &response
                .mount_identity_value(&request)
                .map_err(|error| error.to_string())?,
        )?);
    }
    response
        .validate_for(&request)
        .map_err(|error| format!("invalid workspace response: {error}"))?;
    if serde_json::to_vec(&response)
        .map_err(|error| error.to_string())?
        .len()
        > MAX_WORKSPACE_RESPONSE_BYTES
    {
        return Err("workspace response exceeds its stdout limit"
            .to_string()
            .into());
    }
    match (sender, template) {
        (Some(sender), Some(template)) => {
            let bytes = workspace_view_receipt(&request, &response)?;
            sender
                .send(
                    &bytes,
                    std::slice::from_ref(template.inherited_authority()),
                    lillux::DescriptorTransferBounds::new(MAX_WORKSPACE_VIEW_RECEIPT_BYTES, 1)
                        .map_err(|error| error.to_string())?,
                    deadline,
                )
                .map_err(|error| format!("transfer created workspace view: {error}"))?;
        }
        (None, None) => {}
        _ => {
            return Err("workspace transfer and created-view ownership disagree"
                .to_string()
                .into());
        }
    }
    Ok(response)
}

fn workspace_mutation(mutation: lillux::LinuxOverlayMutation) -> WorkspaceMutation {
    let (kind, normalized_mode, size, content_hash, target) = match mutation.kind {
        lillux::LinuxOverlayMutationKind::UpsertRegular {
            normalized_mode,
            size,
            sha256,
        } => (
            WorkspaceMutationKind::UpsertRegular,
            Some(normalized_mode),
            Some(size),
            Some(sha256),
            None,
        ),
        lillux::LinuxOverlayMutationKind::UpsertSymlink { target } => (
            WorkspaceMutationKind::UpsertSymlink,
            None,
            None,
            None,
            Some(target),
        ),
        lillux::LinuxOverlayMutationKind::DeletePath => {
            (WorkspaceMutationKind::DeletePath, None, None, None, None)
        }
        lillux::LinuxOverlayMutationKind::EnsureDirectory => (
            WorkspaceMutationKind::EnsureDirectory,
            None,
            None,
            None,
            None,
        ),
        lillux::LinuxOverlayMutationKind::OpaqueDirectory => (
            WorkspaceMutationKind::OpaqueDirectory,
            None,
            None,
            None,
            None,
        ),
        lillux::LinuxOverlayMutationKind::Unrepresentable { reason } => (
            WorkspaceMutationKind::Unrepresentable {
                reason: match reason {
                    lillux::LinuxOverlayUnrepresentableReason::UnportableSymlinkTarget => {
                        WorkspaceUnrepresentableReason::UnportableSymlinkTarget
                    }
                    lillux::LinuxOverlayUnrepresentableReason::UnsupportedEntryType => {
                        WorkspaceUnrepresentableReason::UnsupportedEntryType
                    }
                    lillux::LinuxOverlayUnrepresentableReason::NonUtf8Name => {
                        WorkspaceUnrepresentableReason::NonUtf8Name
                    }
                },
            },
            None,
            None,
            None,
            None,
        ),
    };
    WorkspaceMutation {
        path: mutation.path,
        kind,
        normalized_mode,
        size,
        content_hash,
        target,
    }
}

fn workspace_view_receipt(
    request: &AdapterWorkspaceRequest,
    response: &AdapterWorkspaceResponse,
) -> Result<Vec<u8>, String> {
    if request.operation != WorkspaceLifecycleOperation::Create {
        return Err("only Create may deliver a workspace view receipt".to_string());
    }
    response
        .validate_for(request)
        .map_err(|error| error.to_string())?;
    let receipt = WorkspaceViewTransferReceipt {
        protocol: IsolationAdapterProtocolVersion::Current,
        request_digest: canonical_digest(request)?,
        response_digest: canonical_digest(response)?,
    };
    receipt.validate().map_err(|error| error.to_string())?;
    let bytes = canonical_bytes(&receipt)?;
    if bytes.len() > MAX_WORKSPACE_VIEW_RECEIPT_BYTES {
        return Err("workspace view receipt exceeds the protocol bound".to_string());
    }
    Ok(bytes)
}

fn canonical_bytes<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let value = serde_json::to_value(value).map_err(|error| error.to_string())?;
    lillux::canonical_json(&value)
        .map(String::into_bytes)
        .map_err(|error| error.to_string())
}

fn canonical_digest<T: serde::Serialize>(value: &T) -> Result<String, String> {
    Ok(lillux::sha256_hex(&canonical_bytes(value)?))
}

fn supported_capabilities(
    inspection: &lillux::LinuxSandboxInspection,
) -> BTreeSet<IsolationCapability> {
    let mut capabilities = BTreeSet::new();
    if inspection.private_root {
        capabilities.insert(IsolationCapability::FilesystemPrivateRoot);
        if cfg!(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )) {
            capabilities.insert(IsolationCapability::ProcessTargetLimits);
        }
    }
    if inspection.descriptor_mounts {
        capabilities.extend([
            IsolationCapability::FilesystemFdReadOnly,
            IsolationCapability::FilesystemFdWritable,
            IsolationCapability::FilesystemOrderedOverlays,
        ]);
    }
    if inspection.overlay_workspace {
        capabilities.extend([
            IsolationCapability::FilesystemProjectWorkspaceCow,
            IsolationCapability::FilesystemWorkspaceDelta,
        ]);
    }
    if inspection.fixed_parent_views {
        capabilities.insert(IsolationCapability::FilesystemFixedParentViews);
    }
    if inspection.private_tmp {
        capabilities.insert(IsolationCapability::FilesystemPrivateTmp);
    }
    if inspection.pid_namespace_proc {
        capabilities.insert(IsolationCapability::FilesystemPidNamespaceProc);
    }
    if inspection.nested_sandbox {
        capabilities.insert(IsolationCapability::ProcessNestedSandbox);
    }
    if inspection.minimal_devices {
        capabilities.insert(IsolationCapability::DevicesMinimal);
    }
    if inspection.character_devices {
        capabilities.insert(IsolationCapability::DevicesCharacterGrant);
    }
    if inspection.exact_environment {
        capabilities.insert(IsolationCapability::EnvironmentExact);
    }
    capabilities.insert(IsolationCapability::NetworkHost);
    if inspection.isolated_network {
        capabilities.insert(IsolationCapability::NetworkIsolated);
    }
    if inspection.isolated_pid_namespace {
        capabilities.insert(IsolationCapability::ProcessIsolatedPidNamespace);
        // Permission is separately admitted from the signed declaration and
        // this inspection of the actual captured adapter. Grammar is not a grant.
        if cfg!(target_os = "linux") {
            capabilities.insert(IsolationCapability::ProcessOriginalNamespaceTerminalReporting);
        }
    }
    capabilities.extend([
        IsolationCapability::ProcessTargetPidReporting,
        IsolationCapability::IpcTargetUnixStream,
        IsolationCapability::IpcTargetSealedPayload,
    ]);
    if inspection.process_group_containment {
        capabilities.insert(IsolationCapability::LifecycleSharedProcessGroup);
    }
    capabilities
}

fn host_target() -> Result<IsolationTargetTriple, String> {
    if cfg!(all(
        target_arch = "x86_64",
        target_os = "linux",
        target_env = "gnu"
    )) {
        Ok(IsolationTargetTriple::X86_64UnknownLinuxGnu)
    } else if cfg!(all(
        target_arch = "aarch64",
        target_os = "linux",
        target_env = "gnu"
    )) {
        Ok(IsolationTargetTriple::Aarch64UnknownLinuxGnu)
    } else {
        Err("native Lillux isolation does not support this target".to_string())
    }
}

fn read_request<T: serde::de::DeserializeOwned>(fd: u32) -> Result<T, String> {
    let bytes = lillux::read_sealed_inherited_descriptor(fd, MAX_REQUEST_BYTES)?;
    from_json_slice_strict(&bytes).map_err(|error| format!("parse strict request JSON: {error}"))
}

fn parse_descriptor(value: &OsStr) -> Result<u32, String> {
    value
        .to_str()
        .ok_or_else(|| "request descriptor is not UTF-8".to_string())?
        .parse::<u32>()
        .map_err(|_| "request descriptor is not numeric".to_string())
}

fn write_json_response<T: serde::Serialize>(response: &T, max_bytes: usize) -> ! {
    let bytes = serde_json::to_vec(response)
        .unwrap_or_else(|error| fail(&format!("serialize adapter response: {error}")));
    if bytes.len() > max_bytes {
        fail("adapter response exceeds protocol limit");
    }
    if std::io::stdout().write_all(&bytes).is_err() {
        std::process::exit(1);
    }
    std::process::exit(0)
}

/// A launch refused because the sandbox child refused a declared overlay
/// placeholder: the same closed reason and project-relative path as a freeze
/// refusal, as a launch refusal's details.
fn emit_placeholder_launch_refusal(
    status_fd: u32,
    refusal: &lillux::LinuxOverlayPlaceholderRefusal,
) -> ! {
    let mut document = workspace_refusal_document(refusal);
    document.refused.code = IsolationDiagnosticCode::LaunchRefused;
    if let Ok(mut bytes) = serde_json::to_vec(&document) {
        bytes.push(b'\n');
        let _ = lillux::write_inherited_descriptor(status_fd, &bytes);
    }
    std::process::exit(126)
}

fn emit_refusal(status_fd: u32, message: String) -> ! {
    let document = LauncherRefusalDocument {
        refused: IsolationDiagnostic {
            code: IsolationDiagnosticCode::LaunchRefused,
            message,
            details: BTreeMap::new(),
        },
    };
    if let Ok(mut bytes) = serde_json::to_vec(&document) {
        bytes.push(b'\n');
        let _ = lillux::write_inherited_descriptor(status_fd, &bytes);
    }
    std::process::exit(126)
}

fn fail(message: &str) -> ! {
    eprintln!("ryeos-lillux-isolation-adapter: {message}");
    std::process::exit(125)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_not_executed_document_is_bounded_and_free_of_control_characters() {
        let document = not_executed_document("exec", 2, "target=/x\n\u{1b}[31mred\t");
        assert_eq!(
            document,
            serde_json::json!({
                "schema": ISOLATION_TARGET_NOT_EXECUTED_STATUS_SCHEMA,
                "not-executed": {"stage": "exec", "errno": 2, "diagnostic": "target=/x  [31mred "},
            })
        );
        let long = "é".repeat(MAX_NOT_EXECUTED_DIAGNOSTIC_BYTES);
        let document = not_executed_document("setup", 0, &long);
        let diagnostic = document["not-executed"]["diagnostic"].as_str().unwrap();
        assert!(diagnostic.len() <= MAX_NOT_EXECUTED_DIAGNOSTIC_BYTES);
        assert!(diagnostic.len() > MAX_NOT_EXECUTED_DIAGNOSTIC_BYTES - 2);
    }

    #[test]
    fn a_placeholder_refusal_becomes_a_typed_workspace_refusal_document() {
        let document = workspace_refusal_document(&lillux::LinuxOverlayPlaceholderRefusal {
            reason: lillux::LinuxOverlayPlaceholderReason::PlaceholderNotEmpty,
            path: ".ryeos/tools/ryeos/core/evaluate".into(),
        });
        assert_eq!(
            document.refused.code,
            IsolationDiagnosticCode::WorkspaceRefused
        );
        assert_eq!(
            document.refused.details,
            BTreeMap::from([
                (
                    "placeholder_refusal".to_string(),
                    "placeholder_not_empty".to_string()
                ),
                (
                    "path".to_string(),
                    ".ryeos/tools/ryeos/core/evaluate".to_string()
                ),
            ])
        );
        document.refused.validate().unwrap();
    }

    fn payload_authority(fd: u32) -> ryeos_isolation_protocol::IsolationAuthority {
        ryeos_isolation_protocol::IsolationAuthority {
            id: ryeos_isolation_protocol::IsolationAuthorityId::new("sealed-payload").unwrap(),
            inherited_fd: fd,
            purpose: IsolationAuthorityPurpose::TargetSealedPayload,
        }
    }

    #[test]
    fn sealed_payload_binding_accepts_only_a_fully_sealed_memory_file() {
        let sealed = lillux::sealed_secret_descriptor::seal_secret_payload(b"value").unwrap();
        let fd = sealed.inherited_descriptor().unwrap();
        assert_eq!(
            sealed_payload_binding(&payload_authority(fd), 5).unwrap(),
            (fd, 5)
        );
        assert!(sealed_payload_binding(&payload_authority(fd), 2).is_err());
        let mut wrong = payload_authority(fd);
        wrong.purpose = IsolationAuthorityPurpose::TargetDuplexChannel;
        assert!(sealed_payload_binding(&wrong, 5).is_err());

        let directory = std::env::temp_dir().join(format!(
            "lillux-adapter-plain-{}-{}",
            std::process::id(),
            fd
        ));
        std::fs::write(&directory, b"value").unwrap();
        let plain = std::fs::File::open(&directory).unwrap();
        let _ = std::fs::remove_file(&directory);
        let plain_fd = std::os::fd::AsRawFd::as_raw_fd(&plain) as u32;
        let error = sealed_payload_binding(&payload_authority(plain_fd), 5).unwrap_err();
        assert!(error.contains("sealable memory file"), "{error}");
    }

    #[test]
    fn target_descriptors_merge_sorted_and_refuse_a_shared_target() {
        let merged = merge_target_descriptors(vec![(9, 0), (10, 7)], vec![(11, 5)]).unwrap();
        assert_eq!(merged, vec![(9, 0), (11, 5), (10, 7)]);
        assert!(merge_target_descriptors(vec![(9, 5)], vec![(11, 5)]).is_err());
    }

    #[test]
    fn applied_status_requires_exact_held_mount_echo_before_publication() {
        let held = lillux::LinuxSandboxMountPreparationReceipt {
            schema: 1,
            owned_child_pid: 42,
            mount_count: 3,
            destination_access_sha256: [7; 32],
        };
        let mut receipt = lillux::LinuxSandboxAppliedLaunchReceipt {
            owned_child_pid: 42,
            namespace_pid: 1,
            effective_uid: 1,
            effective_gid: 1,
            no_new_privs: true,
            seccomp_mode: 2,
            executable_sha256: [1; 32],
            argv_sha256: [2; 32],
            environment_sha256: [3; 32],
            cwd_sha256: [4; 32],
            post_release_mount_view: lillux::LinuxSandboxMountPreparationCommitments {
                schema: 1,
                mount_count: 3,
                destination_access_sha256: [7; 32],
            },
        };
        assert!(applied_receipt_matches_held(&receipt, &held, 42, true));
        assert!(!applied_receipt_matches_held(&receipt, &held, 42, false));
        receipt.post_release_mount_view.destination_access_sha256[0] ^= 1;
        assert!(!applied_receipt_matches_held(&receipt, &held, 42, true));
        receipt.post_release_mount_view.destination_access_sha256[0] ^= 1;
        receipt.owned_child_pid = 43;
        assert!(!applied_receipt_matches_held(&receipt, &held, 42, true));
    }

    #[test]
    fn workspace_translation_preserves_each_normalized_mutation() {
        assert_eq!(
            lillux::sandbox::MAX_LINUX_OVERLAY_SYMLINK_TARGET_BYTES,
            ryeos_isolation_protocol::MAX_WORKSPACE_SYMLINK_TARGET_BYTES,
        );
        let cases = [
            (
                lillux::LinuxOverlayMutationKind::UpsertRegular {
                    normalized_mode: 0o755,
                    size: 7,
                    sha256: "a".repeat(64),
                },
                WorkspaceMutationKind::UpsertRegular,
            ),
            (
                lillux::LinuxOverlayMutationKind::UpsertSymlink {
                    target: "../lib/interpreter".into(),
                },
                WorkspaceMutationKind::UpsertSymlink,
            ),
            (
                lillux::LinuxOverlayMutationKind::DeletePath,
                WorkspaceMutationKind::DeletePath,
            ),
            (
                lillux::LinuxOverlayMutationKind::EnsureDirectory,
                WorkspaceMutationKind::EnsureDirectory,
            ),
            (
                lillux::LinuxOverlayMutationKind::OpaqueDirectory,
                WorkspaceMutationKind::OpaqueDirectory,
            ),
            (
                lillux::LinuxOverlayMutationKind::Unrepresentable {
                    reason: lillux::LinuxOverlayUnrepresentableReason::UnportableSymlinkTarget,
                },
                WorkspaceMutationKind::Unrepresentable {
                    reason: WorkspaceUnrepresentableReason::UnportableSymlinkTarget,
                },
            ),
            (
                lillux::LinuxOverlayMutationKind::Unrepresentable {
                    reason: lillux::LinuxOverlayUnrepresentableReason::UnsupportedEntryType,
                },
                WorkspaceMutationKind::Unrepresentable {
                    reason: WorkspaceUnrepresentableReason::UnsupportedEntryType,
                },
            ),
            (
                lillux::LinuxOverlayMutationKind::Unrepresentable {
                    reason: lillux::LinuxOverlayUnrepresentableReason::NonUtf8Name,
                },
                WorkspaceMutationKind::Unrepresentable {
                    reason: WorkspaceUnrepresentableReason::NonUtf8Name,
                },
            ),
        ];
        for (kind, expected) in cases {
            let mutation = workspace_mutation(lillux::LinuxOverlayMutation {
                path: "output/member".into(),
                kind,
            });
            assert_eq!(mutation.path, "output/member");
            assert_eq!(mutation.kind, expected);
            mutation.validate().unwrap();
            let wire = serde_json::to_value(&mutation).unwrap();
            let decoded: WorkspaceMutation = serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(decoded, mutation);
            match expected {
                WorkspaceMutationKind::UpsertRegular => {
                    assert_eq!(mutation.normalized_mode, Some(0o755));
                    assert_eq!(mutation.size, Some(7));
                    assert_eq!(
                        mutation.content_hash.as_deref(),
                        Some("a".repeat(64).as_str())
                    );
                    assert!(wire["target"].is_null());
                }
                WorkspaceMutationKind::UpsertSymlink => {
                    assert_eq!(mutation.target.as_deref(), Some("../lib/interpreter"));
                    assert!(wire["normalized_mode"].is_null());
                    assert!(wire["size"].is_null());
                    assert!(wire["content_hash"].is_null());
                }
                _ => assert!(wire["target"].is_null()),
            }
        }
    }

    #[test]
    fn capability_projection_does_not_claim_aggregate_resources() {
        let capabilities =
            supported_capabilities(&lillux::LinuxSandboxInspection::declared_native_contract());
        assert!(capabilities.contains(&IsolationCapability::FilesystemPrivateRoot));
        assert!(capabilities.contains(&IsolationCapability::NetworkIsolated));
        assert!(capabilities.contains(&IsolationCapability::FilesystemWorkspaceDelta));
        assert!(capabilities.contains(&IsolationCapability::ProcessIsolatedPidNamespace));
        assert!(!capabilities.contains(&IsolationCapability::ProcessHostPidNamespace));
        // The native launch slice exists, but controller receiver ownership
        // and joined qualification are not yet wired: admission stays closed.
        assert!(!capabilities.contains(&IsolationCapability::NetworkIsolatedLoopbackIngress));
    }

    #[test]
    fn adapter_is_self_contained() {
        let request = AdapterInspectionRequest {
            protocol: IsolationAdapterProtocolVersion::Current,
            target: host_target().unwrap(),
            backend_id: BACKEND_ID.to_string(),
            artifacts: BTreeMap::new(),
        };
        request.validate().unwrap();
        assert!(request.artifacts.is_empty());
    }

    #[test]
    fn original_terminal_reporter_requires_native_isolated_pid_namespace() {
        let mut inspection = lillux::LinuxSandboxInspection::declared_native_contract();
        let capability = IsolationCapability::ProcessOriginalNamespaceTerminalReporting;
        assert_eq!(
            supported_capabilities(&inspection).contains(&capability),
            cfg!(target_os = "linux") && inspection.isolated_pid_namespace
        );
        inspection.isolated_pid_namespace = false;
        assert!(!supported_capabilities(&inspection).contains(&capability));
    }

    #[test]
    fn workspace_placeholder_destination_rechecks_relative_data() {
        assert_eq!(
            workspace_placeholder_destination("/workspace", ".ryeos/tools/core/evaluate").unwrap(),
            PathBuf::from("/workspace/.ryeos/tools/core/evaluate")
        );
        for relative in ["", "/abs", "a/../b", "a/./b", "a//b", "a/", ".."] {
            assert!(
                workspace_placeholder_destination("/workspace", relative).is_err(),
                "{relative}"
            );
        }
    }

    #[test]
    fn workspace_receipt_commits_exact_canonical_request_and_full_response() {
        let request: AdapterWorkspaceRequest = serde_json::from_value(serde_json::json!({
            "protocol": IsolationAdapterProtocolVersion::Current,
            "operation": "create", "workspace_id": "workspace-one",
            "launch_owner": "{\"attempt\":1}", "base_snapshot": "a".repeat(64),
            "authorities": [
                {"id":"project", "inherited_fd":10, "purpose":"workspace_project"},
                {"id":"state", "inherited_fd":11, "purpose":"workspace_backend_state"}
            ], "transfer_fd":12, "mount_identity":null, "declared_placeholders":[]
        }))
        .unwrap();
        request.validate().unwrap();
        let mut response = AdapterWorkspaceResponse {
            protocol: request.protocol,
            operation: request.operation,
            workspace_id: request.workspace_id.clone(),
            launch_owner: request.launch_owner.clone(),
            backend_id: BACKEND_ID.to_string(),
            backend_version: ADAPTER_BUILD.to_string(),
            pinned_root_identities: BTreeMap::from([
                ("project".to_string(), "dev1-ino2".to_string()),
                ("backend_state".to_string(), "dev1-ino3".to_string()),
            ]),
            mount_identity: None,
            view_descriptor_identity: Some("b".repeat(64)),
            mutation_content_root: None,
            mutations: Vec::new(),
            destroyed: false,
        };
        response.mount_identity =
            Some(canonical_digest(&response.mount_identity_value(&request).unwrap()).unwrap());
        let bytes = workspace_view_receipt(&request, &response).unwrap();
        assert!(bytes.len() <= MAX_WORKSPACE_VIEW_RECEIPT_BYTES);
        let receipt: WorkspaceViewTransferReceipt = from_json_slice_strict(&bytes).unwrap();
        assert_eq!(bytes, canonical_bytes(&receipt).unwrap());
        assert_eq!(receipt.request_digest, canonical_digest(&request).unwrap());
        assert_eq!(
            receipt.response_digest,
            canonical_digest(&response).unwrap()
        );
        let mut changed = response.clone();
        changed.backend_version.push_str("-changed");
        assert_ne!(canonical_digest(&changed).unwrap(), receipt.response_digest);
        let mut changed = request.clone();
        changed.transfer_fd = Some(13);
        assert_ne!(canonical_digest(&changed).unwrap(), receipt.request_digest);
        changed.operation = WorkspaceLifecycleOperation::Destroy;
        assert!(workspace_view_receipt(&changed, &response).is_err());
    }
}
