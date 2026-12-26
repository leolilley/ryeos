//! Guest entrypoint of a Modal lease: the one executable the facade uploads.
//!
//! The adapter has already staged and sealed the runtime archive, the signed
//! import and the guest package under `/ryeos/stage`, and delivers the signed
//! assignment as this process's stdin. The launcher installs those inputs where
//! the occurrence owner expects them and starts the owner with the fixed
//! `--assignment-b64` argument. It adds no trust: the owner re-verifies every
//! digest and signature, starting from the controller key the signed
//! assignment names, against its measured installed runtime.

mod launch;

use std::ffi::OsString;
use std::io::Read as _;
use std::process::ExitCode;

use anyhow::{Context as _, Result, ensure};
use ryeos_external_execution_contract::guest_import_authorization::MAX_SIGNED_GUEST_OCCURRENCE_ASSIGNMENT_BYTES;

use launch::{Layout, launch, require_administrator_start};

const GUEST_ROOT: &str = "/ryeos";

/// The child descriptor the sealed owner executable is started from.
const OWNER_EXECUTABLE_FD: u32 = 3;

/// Read the whole assignment, refusing an empty or oversize one.
fn read_assignment(input: &mut impl std::io::Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input
        .take(MAX_SIGNED_GUEST_OCCURRENCE_ASSIGNMENT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .context("read assignment from stdin")?;
    ensure!(!bytes.is_empty(), "assignment on stdin is empty");
    ensure!(
        bytes.len() <= MAX_SIGNED_GUEST_OCCURRENCE_ASSIGNMENT_BYTES,
        "assignment on stdin exceeds its bound"
    );
    Ok(bytes)
}

/// Run the sealed owner executable with exactly these arguments, no shell, no
/// inherited environment and no stdin, and report its exit code. The owner is
/// run as a child rather than replacing this process because Lillux has no
/// process-replacing exec helper yet. The child's output is passed on.
fn run_owner(
    owner: &lillux::InheritedDescriptorAuthority,
    args: &[OsString],
    timeout_seconds: f64,
) -> Result<i32> {
    let mut request = lillux::SubprocessRequest {
        cmd: String::new(),
        argv0: Some("ryeos-external-guest-occurrence-owner".to_owned()),
        args: args
            .iter()
            .map(|arg| {
                arg.to_str()
                    .map(str::to_owned)
                    .context("owner argument is not UTF-8")
            })
            .collect::<Result<_>>()?,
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
    let result = lillux::run(request);
    eprint!("{}", result.stderr);
    print!("{}", result.stdout);
    ensure!(!result.timed_out, "the owner timed out");
    Ok(result.exit_code)
}

fn run() -> Result<i32> {
    ensure!(
        std::env::args_os().len() == 1,
        "the launcher takes no arguments"
    );
    let assignment = read_assignment(&mut std::io::stdin().lock())?;
    launch(
        &Layout::new(GUEST_ROOT),
        &assignment,
        &require_administrator_start,
        &mut run_owner,
    )
}

fn main() -> ExitCode {
    match run() {
        Ok(0) => ExitCode::SUCCESS,
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(error) => {
            eprintln!("ryeos-modal-guest-launcher: {error:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversize_or_empty_assignment_is_refused() {
        assert!(read_assignment(&mut std::io::empty()).is_err());
        let exact = vec![b'a'; MAX_SIGNED_GUEST_OCCURRENCE_ASSIGNMENT_BYTES];
        assert_eq!(read_assignment(&mut exact.as_slice()).unwrap(), exact);
        let over = vec![b'a'; MAX_SIGNED_GUEST_OCCURRENCE_ASSIGNMENT_BYTES + 1];
        assert!(read_assignment(&mut over.as_slice()).is_err());
    }
}
