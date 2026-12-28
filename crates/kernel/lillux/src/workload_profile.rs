//! The stack a sandboxed launch asks for before it makes its namespaces.
//!
//! On a host whose AppArmor restricts user namespaces, the node daemon runs
//! under a profile that grants `userns` (`host_service::apparmor`). Its
//! sandbox child writes `stack <profile>-sandboxed` to `/proc/self/attr/exec`
//! (while `/proc` is still the host's writable one; the workload's own `/proc`
//! is read-only), makes the namespaces under the grant, and the workload runs
//! as the daemon profile stacked with a profile that has no `userns` rule. A
//! stack only narrows, which the kernel allows under `no_new_privs`. When the
//! child runs under the daemon profile and the write fails, the launch is
//! refused: the workload is never started with the grant.

use crate::host_service::apparmor::sandboxed_profile_name;

const CURRENT_LABEL: &str = "/proc/self/attr/current";
const EXEC_LABEL: &str = "/proc/self/attr/exec";
const PROFILE_PREFIX: &str = "ryeos-userns-";

/// The stack request for a process whose label is `label`, or `None` when it
/// does not run under a daemon profile of this kind (no restriction, no
/// profile installed, or already stacked).
fn stack_request(label: &str) -> Option<String> {
    let name = label.trim().split(" (").next()?;
    let digest = name.strip_prefix(PROFILE_PREFIX)?;
    let named = digest.len() == 16 && digest.bytes().all(|b| b.is_ascii_hexdigit());
    named.then(|| format!("stack {}", sandboxed_profile_name(name)))
}

/// Why a workload could not be given its stack.
#[derive(Debug)]
pub(crate) struct StackRefusal {
    pub(crate) profile: String,
    pub(crate) cause: std::io::Error,
}

impl std::fmt::Display for StackRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the sandbox could not stack the profile {} onto the workload ({}); the host's AppArmor profile for this node may be out of date: run `ryeos node host setup` as the administrator",
            self.profile, self.cause
        )
    }
}

/// Ask for the stack when this process runs under the daemon profile. Called
/// in the sandbox child, after its namespaces exist and before the exec. A
/// process under no such profile asks for nothing.
pub fn request_workload_stack() -> Result<(), String> {
    let Ok(label) = std::fs::read_to_string(CURRENT_LABEL) else {
        return Ok(());
    };
    let Some(request) = stack_request(&label) else {
        return Ok(());
    };
    std::fs::write(EXEC_LABEL, request.as_bytes()).map_err(|cause| {
        StackRefusal {
            profile: request.trim_start_matches("stack ").to_owned(),
            cause,
        }
        .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::stack_request;

    #[test]
    fn a_daemon_profile_label_asks_for_its_sandboxed_stack() {
        assert_eq!(
            stack_request("ryeos-userns-0c635093893acf83 (enforce)\n").as_deref(),
            Some("stack ryeos-userns-0c635093893acf83-sandboxed")
        );
    }

    #[test]
    fn no_other_label_asks_for_anything() {
        for label in [
            "unconfined\n",
            "unprivileged_userns (enforce)\n",
            "ryeos-userns-0c635093893acf83//&ryeos-userns-0c635093893acf83-sandboxed (enforce)\n",
            "ryeos-userns-short (enforce)\n",
            "ryeos-userns-zzzzzzzzzzzzzzzz (enforce)\n",
            "",
        ] {
            assert_eq!(stack_request(label), None, "{label:?}");
        }
    }
}
