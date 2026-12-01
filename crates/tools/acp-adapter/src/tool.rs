//! Start the tool from verified bytes only.
//!
//! The launch hands down the path of a file inside the pinned, activated
//! realization the session's enclosure holds; the tool's signed data names
//! the sha256 its bytes must have. The adapter streams that file into a
//! sealed executable descriptor through Lillux, which refuses the bytes
//! unless their size and digest match, and runs the tool from that
//! descriptor. The path is never searched, never named by the tool, and
//! never re-opened after verification, so a swapped file is refused and a
//! later swap cannot change what runs.

use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use crate::config::{CAPTURE_DIGEST_ENV, TOOL_EXECUTABLE_ENV};

const MAX_TOOL_BYTES: u64 = 1024 * 1024 * 1024;

pub struct RunningTool {
    pub child: Child,
    /// The sealed descriptor the tool was started from. Held for the tool's
    /// lifetime so the verified bytes stay the ones that ran.
    _executable: lillux::InheritedDescriptorAuthority,
}

impl RunningTool {
    /// The process group the tool leads.
    pub fn group(&self) -> u32 {
        self.child.id()
    }
}

/// Verify the tool's bytes against `expected_sha256` and start it as the
/// leader of its own process group. Returns the tool with its input and
/// output pipes.
pub fn start_verified(
    path: &Path,
    expected_sha256: &str,
    args: &[String],
) -> Result<(RunningTool, ChildStdin, ChildStdout), String> {
    let mut file = std::fs::File::open(path)
        .map_err(|error| format!("open the tool's pinned executable: {error}"))?;
    let size = file
        .metadata()
        .map_err(|error| format!("inspect the tool's pinned executable: {error}"))?
        .len();
    if size == 0 || size > MAX_TOOL_BYTES {
        return Err(format!(
            "the tool's executable is {size} bytes, outside 1..={MAX_TOOL_BYTES}"
        ));
    }
    let executable = lillux::sealed_executable_memfd_from_reader(
        c"ryeos-acp-tool",
        &mut file,
        size,
        expected_sha256,
        MAX_TOOL_BYTES,
    )
    .map_err(|error| format!("the tool's executable is not the pinned one: {error}"))?;
    drop(file);
    let mut command = Command::new(executable.path());
    command
        .args(args)
        .env_remove(CAPTURE_DIGEST_ENV)
        .env_remove(TOOL_EXECUTABLE_ENV)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = lillux::child_group::spawn_in_own_group(&mut command)
        .map_err(|error| format!("start the tool: {error}"))?;
    let stdin = child.stdin.take().ok_or("the tool has no input pipe")?;
    let stdout = child.stdout.take().ok_or("the tool has no output pipe")?;
    Ok((
        RunningTool {
            child,
            _executable: executable,
        },
        stdin,
        stdout,
    ))
}

/// Stop the tool's whole process group: everything it started goes with it.
pub fn stop_group(tool: &mut RunningTool) {
    lillux::child_group::signal_group(tool.group(), lillux::child_group::GroupSignal::Kill);
    let _ = tool.child.wait();
}
