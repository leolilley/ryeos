//! Native probe: a project mounted read-only through the isolation plan's own
//! project-mount resolvers refuses a write at the process, and the same view
//! mounted writable accepts it.
//!
//! It runs on a host that admits unprivileged user and mount namespaces and
//! skips elsewhere; `RYEOS_PROJECT_MOUNT_NATIVE=1` makes it required (an
//! unsupported host fails) and `=0` skips it. The binary has no test harness:
//! it is run three ways, told apart by environment variables. The plain run
//! starts itself once per access; a `CHILD` run builds the mount with
//! `project_mount_for_probe`, enters a private root holding this binary at
//! `/bin/probe`, and waits for its target; a `TARGET` run is that target.

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use lillux::sandbox::{
        LinuxSandboxExit, LinuxSandboxLifecycle, LinuxSandboxMount, LinuxSandboxMountAccess,
        LinuxSandboxNetwork, LinuxSandboxProcFilesystem, LinuxSandboxRequest,
    };
    use ryeos_state::objects::ProjectFile;

    const FILE: &str = "file";
    const CONTENT: &[u8] = b"view";
    const REPLACED: &[u8] = b"changed";

    /// Exit codes of the in-sandbox target: 0 is the expected behaviour.
    const READ_FAILED: i32 = 10;
    const WRITE_NOT_REFUSED: i32 = 11;
    const WRITE_REFUSED_WRONGLY: i32 = 12;
    const WRITE_NOT_APPLIED: i32 = 13;

    pub fn target(writable: bool) -> i32 {
        let path = Path::new("/project").join(FILE);
        match std::fs::read(&path) {
            Ok(bytes) if bytes == CONTENT => {}
            _ => return READ_FAILED,
        }
        let written = std::fs::write(&path, REPLACED);
        if writable {
            if written.is_err() {
                return WRITE_REFUSED_WRONGLY;
            }
            return match std::fs::read(&path) {
                Ok(bytes) if bytes == REPLACED => 0,
                _ => WRITE_NOT_APPLIED,
            };
        }
        match written {
            Ok(()) => WRITE_NOT_REFUSED,
            Err(error) if error.raw_os_error() == Some(libc::EROFS) => 0,
            Err(_) => WRITE_REFUSED_WRONGLY,
        }
    }

    /// The `CHILD` run: build the project mount from the isolation plan's
    /// resolvers, enter the private root and wait for the target.
    pub fn child(writable: bool, view: &Path) -> Result<i32, String> {
        let proof = ryeos_state::PinnedProjectMaterialization::from_observed_tree_for_test(
            "a".repeat(64),
            view,
            BTreeMap::from([(
                FILE.to_owned(),
                ProjectFile {
                    blob_hash: lillux::sha256_hex(CONTENT),
                    size: CONTENT.len() as u64,
                    normalized_mode: 0o644,
                },
            )]),
        )
        .map_err(|error| format!("prove the project view: {error:#}"))?;
        let (project_mount, _project_handle) = ryeos_engine::isolation::project_mount_for_probe(
            &proof,
            Path::new("/project"),
            writable,
        )
        .map_err(|error| format!("build the project mount: {error}"))?;
        let expected_access = if writable {
            LinuxSandboxMountAccess::Writable
        } else {
            LinuxSandboxMountAccess::ReadOnly
        };
        if project_mount.access != expected_access {
            return Err(format!(
                "the project mount came out {:?}, expected {expected_access:?}",
                project_mount.access
            ));
        }
        let executable_path = std::env::current_exe().map_err(|error| error.to_string())?;
        let executable = lillux::pin_canonical_mount_source(&executable_path)
            .map_err(|error| error.to_string())?;
        let libraries = lillux::pin_canonical_mount_source(Path::new("/usr/lib"))
            .map_err(|error| error.to_string())?;
        let loader_path = std::fs::canonicalize("/lib64/ld-linux-x86-64.so.2")
            .map_err(|error| format!("resolve the host dynamic loader: {error}"))?;
        let loader =
            lillux::pin_canonical_mount_source(&loader_path).map_err(|error| error.to_string())?;
        let readonly = LinuxSandboxMountAccess::ReadOnly;
        let mount = |source: &lillux::InheritedDescriptorAuthority, destination: &str| {
            Ok::<_, String>(LinuxSandboxMount {
                source_fd: source.inherited_descriptor()?,
                destination: PathBuf::from(destination),
                access: readonly,
                layer: 0,
            })
        };
        let request = LinuxSandboxRequest {
            executable: PathBuf::from("/bin/probe"),
            argv0: "project-mount-target".into(),
            arguments: Vec::new(),
            cwd: PathBuf::from("/"),
            environment: BTreeMap::from([(
                "RYEOS_PROJECT_MOUNT_TARGET".into(),
                if writable { "rw" } else { "ro" }.into(),
            )]),
            mounts: vec![
                mount(&executable, "/bin/probe")?,
                mount(&libraries, "/usr/lib")?,
                mount(&loader, "/lib64/ld-linux-x86-64.so.2")?,
                project_mount,
            ],
            fixed_parent_views: Vec::new(),
            overlay: None,
            network: LinuxSandboxNetwork::Isolated,
            private_tmp: true,
            proc_filesystem: LinuxSandboxProcFilesystem::Empty,
            minimal_devices: true,
            character_devices: Vec::new(),
            target_channels: Vec::new(),
            lifecycle: LinuxSandboxLifecycle::Run,
            contain_process_group: true,
            nested_sandbox: false,
            aggregate_limits: None,
            target_limits: None,
        };
        let process = lillux::sandbox::launch_linux_sandbox(request)?;
        match process.wait()? {
            LinuxSandboxExit::Code(code) => Ok(code),
            LinuxSandboxExit::Signal(signal) => Err(format!("the target died on signal {signal}")),
        }
    }

    /// The plain run: once per access, start this binary as the `CHILD`.
    pub fn parent() {
        for access in ["ro", "rw"] {
            let view = tempfile::Builder::new()
                .prefix("ryeos-project-mount-native-")
                .tempdir_in(std::env::current_dir().expect("current test directory"))
                .expect("create the host-side project view");
            std::fs::write(view.path().join(FILE), CONTENT).expect("write the view's file");
            let output = lillux::run(lillux::SubprocessRequest {
                cmd: std::env::current_exe()
                    .expect("native test binary")
                    .to_string_lossy()
                    .into_owned(),
                argv0: None,
                args: Vec::new(),
                cwd: None,
                envs: vec![
                    ("RYEOS_PROJECT_MOUNT_CHILD".into(), access.into()),
                    (
                        "RYEOS_PROJECT_MOUNT_VIEW".into(),
                        view.path().to_string_lossy().into_owned(),
                    ),
                ],
                stdin_data: None,
                timeout: 60.0,
                limits: None,
                inherited_fds: Vec::new(),
                inherited_fd_mappings: Vec::new(),
                supervised_status: None,
            });
            assert!(
                output.success && !output.timed_out,
                "project mount probe ({access}) failed: exit={} stdout={} stderr={}",
                output.exit_code,
                output.stdout,
                output.stderr
            );
            let host_view = std::fs::read(view.path().join(FILE)).expect("read the view back");
            if access == "ro" {
                assert_eq!(
                    host_view, CONTENT,
                    "the read-only run changed the host view"
                );
                println!("PROBE PASS ro: read ok, write refused with EROFS, host file unchanged");
            } else {
                assert_eq!(host_view, REPLACED, "the writable control did not write");
                println!("PROBE PASS rw: read ok, write accepted (control), host file changed");
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    if std::env::args().any(|arg| arg == "--list") {
        // A harness-free test binary answers the runner's listing request.
        println!("project_mount_native: test");
        return;
    }
    if let Ok(access) = std::env::var("RYEOS_PROJECT_MOUNT_TARGET") {
        std::process::exit(linux::target(access == "rw"));
    }
    if let Ok(access) = std::env::var("RYEOS_PROJECT_MOUNT_CHILD") {
        let view = std::env::var_os("RYEOS_PROJECT_MOUNT_VIEW").expect("the view path is absent");
        match linux::child(access == "rw", std::path::Path::new(&view)) {
            Ok(code) => std::process::exit(code),
            Err(error) => {
                eprintln!("project mount probe child failed: {error}");
                std::process::exit(125);
            }
        }
    }
    let requested = std::env::var("RYEOS_PROJECT_MOUNT_NATIVE").ok();
    if requested.as_deref() == Some("0") {
        eprintln!("project mount probe skipped (RYEOS_PROJECT_MOUNT_NATIVE=0)");
        return;
    }
    let host = lillux::process_control::HostFacts::observe(0, &std::env::temp_dir());
    if !host.unshare_user_pid_mount.allowed() {
        let reason = format!("{:?}", host.unshare_user_pid_mount);
        assert!(
            requested.as_deref() != Some("1"),
            "project mount probe required, but this host refuses namespaces: {reason}"
        );
        eprintln!("project mount probe skipped: host namespaces {reason}");
        return;
    }
    linux::parent();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("project mount probe skipped: this platform has no Linux namespaces");
}
