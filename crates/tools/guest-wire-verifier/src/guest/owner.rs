// Proof-only comment: a change under the guest wire verifier must select the native job.
//! The owner start: the measured owner bytes, sealed, as the process image.

use anyhow::Result;
use ryeos_external_execution::guest_import_authorization::ObservedGuestRuntime;
use ryeos_external_execution::guest_owner_start::seal_measured_owner;
use ryeos_external_execution::guest_runtime_product::OWNER_NAME;

/// The child descriptor the sealed owner executable is started from.
const OWNER_EXECUTABLE_FD: u32 = 3;

/// The request that starts the owner from `runtime`'s measured owner bytes.
///
/// The owner executable is sealed into an immutable descriptor after the
/// installed root is rechecked and its manifest is shown to be
/// `assigned_manifest_hash`; the request runs that descriptor and no path. The
/// descriptor is returned so the caller keeps it open until the request has
/// run.
pub(super) fn owner_request(
    runtime: &ObservedGuestRuntime,
    runtime_root: &lillux::PinnedDirectory,
    assigned_manifest_hash: &str,
    assignment: &str,
    timeout_seconds: f64,
) -> Result<(
    lillux::InheritedDescriptorAuthority,
    lillux::SubprocessRequest,
)> {
    let owner = seal_measured_owner(
        "guest wire verifier",
        runtime,
        runtime_root,
        assigned_manifest_hash,
    )?;
    let mut request = lillux::SubprocessRequest {
        cmd: String::new(),
        argv0: Some(OWNER_NAME.to_owned()),
        args: vec!["--assignment-b64".into(), assignment.to_owned()],
        cwd: None,
        envs: Vec::new(),
        stdin_data: None,
        timeout: timeout_seconds,
        limits: None,
        inherited_fds: Vec::new(),
        inherited_fd_mappings: Vec::new(),
        supervised_status: None,
    };
    owner
        .bind_as_subprocess_executable(&mut request, OWNER_EXECUTABLE_FD)
        .map_err(anyhow::Error::msg)?;
    Ok((owner, request))
}
