//! Start-up proof of the kernel features the node's process control needs.
//!
//! A kernel that lacks one of them would otherwise fail later and lazily, on
//! the first runtime attachment or the first exact process-group signal. The
//! node proves both here and refuses to start, naming the missing feature and
//! the Linux release that introduced it.

pub use lillux::host_floor::{KernelFeatureMissing, check_kernel_floor};

/// Run both real probes. The group probe needs the process to lead its own
/// session, so this runs after the session is established.
pub fn require_kernel_floor() -> Result<(), KernelFeatureMissing> {
    check_kernel_floor(
        lillux::local_ipc::validate_peer_process_control_support().map_err(|e| format!("{e:#}")),
        lillux::process_control::prepare_process_group_controller(),
    )
}

/// The daemon's start refusal: the missing feature and the step that clears
/// it, on one line.
pub fn refusal_with_fix(missing: KernelFeatureMissing) -> anyhow::Error {
    let line = missing.to_string();
    let fix = lillux::host_floor::HostFloorRefused::from(missing).fix();
    anyhow::anyhow!("{line}; fix: {fix}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use lillux::host_floor::KernelFeature;

    #[test]
    fn both_probes_passing_admits() {
        assert_eq!(check_kernel_floor(Ok(()), Ok(())), Ok(()));
    }

    #[test]
    fn missing_peer_pidfd_names_feature_and_floor() {
        let error = check_kernel_floor(Err("ENOPROTOOPT".into()), Ok(())).unwrap_err();
        assert_eq!(error.feature, KernelFeature::SoPeerPidfd);
        assert_eq!(
            error.to_string(),
            "kernel_feature_missing: feature so_peerpidfd requires Linux 6.5 or newer: ENOPROTOOPT"
        );
    }

    #[test]
    fn missing_group_signal_names_feature_and_floor() {
        let error = check_kernel_floor(Ok(()), Err("EINVAL".into())).unwrap_err();
        assert_eq!(error.feature, KernelFeature::PidfdSignalProcessGroup);
        assert_eq!(
            error.to_string(),
            "kernel_feature_missing: feature pidfd_signal_process_group requires Linux 6.9 or newer: EINVAL"
        );
    }

    #[test]
    fn peer_failure_is_reported_before_group_failure() {
        let error = check_kernel_floor(Err("a".into()), Err("b".into())).unwrap_err();
        assert_eq!(error.feature, KernelFeature::SoPeerPidfd);
    }

    #[test]
    fn refusal_survives_anyhow_as_the_typed_error() {
        let error =
            anyhow::Error::from(check_kernel_floor(Ok(()), Err("EINVAL".into())).unwrap_err());
        assert!(error.downcast_ref::<KernelFeatureMissing>().is_some());
    }

    #[test]
    fn the_start_refusal_is_one_line_with_the_fix() {
        let missing = check_kernel_floor(Ok(()), Err("EINVAL".into())).unwrap_err();
        let line = format!("{:#}", refusal_with_fix(missing));
        assert!(!line.contains('\n'), "{line}");
        assert!(line.starts_with("kernel_feature_missing: "), "{line}");
        assert!(line.contains("; fix: boot Linux 6.9 or newer"), "{line}");
        assert!(line.contains("linux-generic-hwe-24.04"), "{line}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_host_kernel_meets_the_floor() {
        // The test host is a supported kernel; a failure here is the refusal
        // the daemon would print at start.
        let peer = lillux::local_ipc::validate_peer_process_control_support()
            .map_err(|e| format!("{e:#}"));
        assert_eq!(check_kernel_floor(peer, Ok(())), Ok(()));
    }
}
