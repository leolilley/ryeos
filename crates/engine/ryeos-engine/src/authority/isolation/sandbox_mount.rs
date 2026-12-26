//! The final step from a resolved mount to the mount the sandbox is asked for.

use std::path::PathBuf;

use super::IsolationMountAccess;

/// The layer a plan mount of this access takes: writable grants sit under the
/// read-only ones.
pub(super) fn mount_layer(access: IsolationMountAccess) -> u32 {
    match access {
        IsolationMountAccess::Writable => 10,
        IsolationMountAccess::ReadOnly => 20,
    }
}

/// The one place a resolved mount and its access become the mount the sandbox
/// is asked for. `expected_mount_preparation_commitments` builds every launch
/// mount through it and the qualification probe builds its project mount
/// through it, so a change to the access mapping reaches both.
pub(super) fn sandbox_mount(
    source_fd: u32,
    destination: PathBuf,
    access: IsolationMountAccess,
    layer: u32,
) -> lillux::LinuxSandboxMount {
    lillux::LinuxSandboxMount {
        source_fd,
        destination,
        access: match access {
            IsolationMountAccess::ReadOnly => lillux::LinuxSandboxMountAccess::ReadOnly,
            IsolationMountAccess::Writable => lillux::LinuxSandboxMountAccess::Writable,
        },
        layer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_access_and_layer_a_plan_mount_takes_reach_the_sandbox_mount() {
        let read = sandbox_mount(
            7,
            PathBuf::from("/project"),
            IsolationMountAccess::ReadOnly,
            mount_layer(IsolationMountAccess::ReadOnly),
        );
        assert_eq!(read.access, lillux::LinuxSandboxMountAccess::ReadOnly);
        assert_eq!(read.layer, 20);
        let write = sandbox_mount(
            7,
            PathBuf::from("/project"),
            IsolationMountAccess::Writable,
            mount_layer(IsolationMountAccess::Writable),
        );
        assert_eq!(write.access, lillux::LinuxSandboxMountAccess::Writable);
        assert_eq!(write.layer, 10);
        assert_eq!((read.source_fd, write.source_fd), (7, 7));
    }
}
