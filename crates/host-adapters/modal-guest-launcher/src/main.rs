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
/// process-replacing exec helper yet. It inherits this process's output, so
/// its output reaches the log as it is written, and it is stopped when its
/// timeout passes.
fn run_owner(
    owner: &lillux::InheritedDescriptorAuthority,
    args: &[OsString],
    timeout_seconds: f64,
) -> Result<i32> {
    use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};

    let descriptor = owner.inherited_descriptor().map_err(anyhow::Error::msg)?;
    let mut child = std::process::Command::new(format!("/proc/self/fd/{descriptor}"))
        .arg0("ryeos-external-guest-occurrence-owner")
        .args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .spawn()
        .context("start the sealed owner")?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs_f64(timeout_seconds);
    loop {
        if let Some(status) = child.try_wait().context("wait for the owner")? {
            // An owner ended by a signal reports the shell's 128 + signal,
            // never a code it could have chosen below 128.
            return Ok(status
                .code()
                .or(status.signal().map(|signal| 128 + signal))
                .unwrap_or(1));
        }
        if std::time::Instant::now() >= deadline {
            child.kill().context("stop the timed-out owner")?;
            child.wait().context("reap the timed-out owner")?;
            anyhow::bail!("the owner timed out");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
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

    #[cfg(target_os = "linux")]
    fn sealed(path: &str) -> lillux::InheritedDescriptorAuthority {
        lillux::sealed_executable_memfd(c"test-owner", &std::fs::read(path).unwrap()).unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_sealed_owner_runs_from_its_descriptor_and_reports_its_exit_code() {
        let ok = sealed("/bin/true");
        assert_eq!(run_owner(&ok, &[], 30.0).unwrap(), 0);
        let failing = sealed("/bin/false");
        assert_eq!(run_owner(&failing, &[], 30.0).unwrap(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_owner_past_its_timeout_is_stopped_and_refused() {
        let shell = sealed("/bin/sh");
        let spin = ["-c".into(), "while :; do :; done".into()];
        let error = run_owner(&shell, &spin, 0.3).unwrap_err();
        assert!(error.to_string().contains("timed out"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_owner_killed_by_a_signal_is_not_an_owner_that_chose_its_code() {
        let shell = sealed("/bin/sh");
        let killed = run_owner(&shell, &["-c".into(), "kill -9 $$".into()], 30.0).unwrap();
        assert_eq!(killed, 128 + 9);
        let chose = run_owner(&shell, &["-c".into(), "exit 9".into()], 30.0).unwrap();
        assert_eq!(chose, 9);
    }
}
