//! Commands that execute an exact open file, and a child started from one
//! that outlives the call.
//!
//! The same descriptor-spelled executable, fork custody and inherited
//! descriptor handling as [`super::SubordinateProcess::spawn_pinned`], but the
//! caller keeps the plain child: standard input and output are null, standard
//! error is a file the caller names, and the working directory is the
//! caller's own. The environment is exactly what the caller passes.

use std::process::{Child, Command, Stdio};

use crate::exec::{
    configure_inherited_descriptor_authorities, configure_owner_private_creation_mask,
};
use crate::secure_fs::PinnedRegularFile;

use super::{
    InheritedDescriptorAuthority, SubordinateForkCustody, prepare_subordinate_fork_custody,
};

/// A command that executes the exact open file, with that descriptor
/// inherited by the child as its executable spelling, and the fork custody
/// held for the launch. The scrub hook is the command's first pre-exec hook.
pub(super) fn pinned_command(
    executable: PinnedRegularFile,
    inherited_fds: &mut Vec<InheritedDescriptorAuthority>,
) -> Result<(Command, SubordinateForkCustody), String> {
    executable
        .require_executable()
        .map_err(|error| format!("{error:#}"))?;
    let executable = executable
        .into_inherited_descriptor_path()
        .map_err(|error| format!("{error:#}"))?;
    let mut command = Command::new(executable.path());
    inherited_fds.push(executable);
    let custody = prepare_subordinate_fork_custody(&mut command, inherited_fds)?;
    Ok((command, custody))
}

/// The one place a prepared command is started with its fork custody held.
pub(super) fn start_with_custody(
    mut command: Command,
    custody: SubordinateForkCustody,
) -> std::io::Result<Child> {
    #[cfg(unix)]
    {
        crate::exec::spawn_command_with_fork_custody(&mut command, Some(custody))
    }
    #[cfg(not(unix))]
    {
        let () = custody;
        command.spawn()
    }
}

pub struct DetachedPinnedRequest {
    pub executable: PinnedRegularFile,
    pub args: Vec<String>,
    /// The whole environment of the child; nothing else is inherited.
    pub envs: Vec<(String, String)>,
    /// Where the child's standard error goes.
    pub stderr: std::fs::File,
}

/// Start the executable the request holds. The child's lifetime is the
/// caller's: it is neither waited for nor signalled here.
pub fn spawn_pinned_detached(request: DetachedPinnedRequest) -> Result<Child, String> {
    #[cfg(not(unix))]
    {
        let _ = request;
        return Err(
            "a detached start from an open executable is unavailable on this platform".to_owned(),
        );
    }
    #[cfg(unix)]
    spawn_pinned_detached_unix(request)
}

#[cfg(unix)]
fn spawn_pinned_detached_unix(request: DetachedPinnedRequest) -> Result<Child, String> {
    let mut inherited_fds = Vec::new();
    let (mut command, custody) = pinned_command(request.executable, &mut inherited_fds)?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(request.stderr))
        .args(&request.args)
        .env_clear()
        .envs(
            request
                .envs
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        );
    configure_owner_private_creation_mask(&mut command);
    configure_inherited_descriptor_authorities(&mut command, &inherited_fds)?;
    start_with_custody(command, custody)
        .map_err(|error| format!("spawn detached pinned process: {error}"))
}
