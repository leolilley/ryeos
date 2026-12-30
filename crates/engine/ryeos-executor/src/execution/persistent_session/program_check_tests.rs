use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use ryeos_app::thread_lifecycle::PlanProgram;
use ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling as Ceiling;
use ryeos_state::objects::SessionProcessEnvironmentValue;

use super::program_check::refuse_unrunnable_program;

/// The host's shell with its interpreter path changed to one that is not
/// there (same length, so no table moves), or `None` on a host whose shell is
/// not dynamically linked the usual way.
fn shell_with_absent_interpreter(dir: &Path) -> Option<PathBuf> {
    let mut bytes = std::fs::read("/bin/sh").ok()?;
    let marker = b"/ld-linux-x86-64.so.2\0";
    let at = bytes.windows(marker.len()).position(|w| w == marker)?;
    bytes[at + marker.len() - 2] = b'9';
    let path = dir.join("worker");
    std::fs::write(&path, bytes).ok()?;
    Some(path)
}

fn refuse(
    path: &Path,
    ceiling: Ceiling,
    session: &BTreeMap<String, SessionProcessEnvironmentValue>,
) -> anyhow::Result<()> {
    let env = HashMap::new();
    refuse_unrunnable_program(
        Some(PlanProgram {
            source_path: path,
            args: &[],
            env: &env,
        }),
        ceiling,
        session,
    )
}

#[test]
fn under_node_policy_a_present_dynamic_program_is_admitted_and_an_absent_loader_is_refused() {
    let session = BTreeMap::new();
    // A dynamic program of this host, with everything it needs on the host.
    refuse(Path::new("/bin/sh"), Ceiling::NodePolicy, &session)
        .expect("the host shows everything its shell needs");
    let dir = tempfile::tempdir().unwrap();
    let Some(patched) = shell_with_absent_interpreter(dir.path()) else {
        // Another architecture names another loader file; nothing to patch.
        return;
    };
    let error = refuse(&patched, Ceiling::NodePolicy, &session)
        .expect_err("the interpreter is not on the host");
    let text = error.to_string();
    assert!(text.contains("program interpreter"), "{text}");
    assert!(text.contains("ld-linux-x86-64.so.9"), "{text}");
    assert!(text.contains(&patched.display().to_string()), "{text}");
}

#[test]
fn a_captured_ceiling_is_not_judged_because_its_mounts_are_not_known_here() {
    let session = BTreeMap::new();
    let dir = tempfile::tempdir().unwrap();
    let Some(patched) = shell_with_absent_interpreter(dir.path()) else {
        return;
    };
    for ceiling in [Ceiling::CapturedExecution, Ceiling::CapturedInputs] {
        refuse(&patched, ceiling, &session).expect("left to the launch");
    }
}

#[test]
fn the_one_function_the_spawn_path_reads_binds_system_directories_only_under_node_policy() {
    use ryeos_engine::isolation::system_runtime_mount_roots;
    assert!(!system_runtime_mount_roots(Ceiling::NodePolicy).is_empty());
    assert!(system_runtime_mount_roots(Ceiling::CapturedExecution).is_empty());
    assert!(system_runtime_mount_roots(Ceiling::CapturedInputs).is_empty());
}

#[test]
fn what_cannot_be_judged_is_not_refused() {
    let session = BTreeMap::new();
    refuse_unrunnable_program(None, Ceiling::NodePolicy, &session).unwrap();
    refuse(
        Path::new("/nonexistent/worker"),
        Ceiling::NodePolicy,
        &session,
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    if let Some(patched) = shell_with_absent_interpreter(dir.path()) {
        let with_path = BTreeMap::from([(
            "LD_LIBRARY_PATH".to_owned(),
            SessionProcessEnvironmentValue::Literal {
                value: "/opt/libs".to_owned(),
            },
        )]);
        refuse(&patched, Ceiling::NodePolicy, &with_path).unwrap();
    }
}
