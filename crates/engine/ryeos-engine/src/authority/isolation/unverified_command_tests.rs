use std::path::{Path, PathBuf};

use super::*;
use crate::authority::isolation::tests::write_policy;
use crate::authority::isolation::{
    IsolationCommandDelivery, IsolationFilesystemAuthorityCeiling, IsolationLaunchContext,
    IsolationNetworkAuthorityCeiling, IsolationPolicy, IsolationProjectAuthority, IsolationRuntime,
};

fn place<'a>(
    lexical: &'a Path,
    canonical: &'a Path,
    app_root: Option<&'a Path>,
    bundle_roots: &'a [PathBuf],
) -> UnverifiedCommandPlace<'a> {
    UnverifiedCommandPlace {
        lexical,
        canonical,
        app_root,
        app_root_destination: app_root,
        runtime_workspace_project: None,
        bundle_roots,
    }
}

#[cfg(unix)]
fn executable(path: &Path, body: &[u8]) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn step_of(error: &EngineError) -> CommandCaptureStep {
    match error {
        EngineError::CommandNotCaptured { step, .. } => *step,
        other => panic!("expected a typed capture failure, got {other}"),
    }
}

#[test]
fn a_command_spelled_and_resolved_on_the_system_surface_is_system_surface() {
    let lexical = Path::new("/bin/sh");
    let canonical = std::fs::canonicalize(lexical).unwrap();
    assert_eq!(
        classify_unverified_command(&place(lexical, &canonical, None, &[])),
        UnverifiedCommandClass::SystemSurface
    );
}

#[cfg(unix)]
#[test]
fn a_link_off_the_surface_to_a_system_file_is_captured_not_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let link = dir.path().join("sh");
    std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
    let canonical = std::fs::canonicalize(&link).unwrap();
    assert_eq!(
        classify_unverified_command(&place(&link, &canonical, None, &[])),
        UnverifiedCommandClass::Captured
    );
}

#[test]
fn node_and_bundle_code_are_told_apart_from_other_commands() {
    let app_root = tempfile::tempdir().unwrap();
    let app_root = std::fs::canonicalize(app_root.path()).unwrap();
    let node_command = app_root.join("bin/tool");
    assert_eq!(
        classify_unverified_command(&place(&node_command, &node_command, Some(&app_root), &[])),
        UnverifiedCommandClass::NodeOrBundle
    );

    let bundle = tempfile::tempdir().unwrap();
    let bundle_roots = [std::fs::canonicalize(bundle.path()).unwrap()];
    let bundle_command = bundle_roots[0].join("tools/run");
    assert_eq!(
        classify_unverified_command(&place(
            &bundle_command,
            &bundle_command,
            None,
            &bundle_roots
        )),
        UnverifiedCommandClass::NodeOrBundle
    );

    let other = tempfile::tempdir().unwrap();
    let other_command = std::fs::canonicalize(other.path()).unwrap().join("python");
    assert_eq!(
        classify_unverified_command(&place(
            &other_command,
            &other_command,
            Some(&app_root),
            &bundle_roots
        )),
        UnverifiedCommandClass::Captured
    );
}

#[test]
fn a_runtime_workspace_project_under_the_app_root_is_project_code() {
    let app_root = tempfile::tempdir().unwrap();
    let app_root = std::fs::canonicalize(app_root.path()).unwrap();
    let project = app_root.join("workspaces/w1/project");
    let command = project.join(".venv/bin/python");
    let classified = classify_unverified_command(&UnverifiedCommandPlace {
        lexical: &command,
        canonical: &command,
        app_root: Some(&app_root),
        app_root_destination: Some(&app_root),
        runtime_workspace_project: Some((&project, &project)),
        bundle_roots: &[],
    });
    assert_eq!(classified, UnverifiedCommandClass::Captured);
}

#[test]
fn a_missing_command_fails_at_the_resolve_step() {
    let dir = tempfile::tempdir().unwrap();
    let error = resolve_unverified_command(&dir.path().join("absent")).unwrap_err();
    assert_eq!(step_of(&error), CommandCaptureStep::Resolve);
    assert!(
        error.to_string().contains("command_capture_resolve_failed"),
        "{error}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_captured_command_is_an_immutable_copy_of_the_bytes_read() {
    let dir = tempfile::tempdir().unwrap();
    let command = dir.path().join("tool");
    executable(&command, b"#!/bin/sh\nprintf captured\n");
    let canonical = resolve_unverified_command(&command).unwrap();
    let (handle, _digest) =
        seal_unverified_command_for_disabled(&command, &canonical, 1 << 20).unwrap();
    std::fs::write(&command, b"#!/bin/sh\nprintf mutated\n").unwrap();
    assert_eq!(
        std::fs::read(handle.path()).unwrap(),
        b"#!/bin/sh\nprintf captured\n"
    );
    assert!(std::fs::write(handle.path(), b"mutate").is_err());
}

#[cfg(unix)]
#[test]
fn capture_failures_name_their_step() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain");
    std::fs::write(&plain, b"data").unwrap();
    let canonical = resolve_unverified_command(&plain).unwrap();
    let error = seal_unverified_command_for_disabled(&plain, &canonical, 1 << 20).unwrap_err();
    assert_eq!(step_of(&error), CommandCaptureStep::NotExecutable);

    let large = dir.path().join("large");
    executable(&large, &[b'x'; 64]);
    let canonical = resolve_unverified_command(&large).unwrap();
    let error = seal_unverified_command_for_disabled(&large, &canonical, 16).unwrap_err();
    assert_eq!(step_of(&error), CommandCaptureStep::Read);

    let moved = dir.path().join("moved");
    executable(&moved, b"#!/bin/sh\n");
    let other = dir.path().join("other");
    executable(&other, b"#!/bin/sh\n");
    let canonical = resolve_unverified_command(&other).unwrap();
    let error = seal_unverified_command_for_disabled(&moved, &canonical, 1 << 20).unwrap_err();
    assert_eq!(step_of(&error), CommandCaptureStep::Changed);
}

fn request(cmd: &str, cwd: &Path) -> lillux::SubprocessRequest {
    lillux::SubprocessRequest {
        cmd: cmd.to_owned(),
        argv0: None,
        args: Vec::new(),
        cwd: Some(cwd.to_string_lossy().into_owned()),
        envs: Vec::new(),
        stdin_data: None,
        timeout: 5.0,
        limits: None,
        inherited_fds: Vec::new(),
        inherited_fd_mappings: Vec::new(),
        supervised_status: None,
    }
}

fn context<'a>(project: &'a Path, bundle_roots: &'a [PathBuf]) -> IsolationLaunchContext<'a> {
    IsolationLaunchContext {
        immutable_project: None,
        workspace_view: None,
        project_path: project,
        project_authority: IsolationProjectAuthority::ReadOnly,
        filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
        network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
        live_access: None,
        state_root: None,
        bundle_state_home: None,
        checkpoint_dir: None,
        checkpoint_authority: None,
        daemon_socket_path: None,
        captured_callback_socket: false,
        bundle_roots,
        verified_code: &[],
        verified_command: None,
        external_read_only_mounts: &[],
        writable_runtime_view_mounts: &[],
        producer_prepared_mounts: &[],
        target_channels: &[],
        target_sealed_payloads: &[],
        item_ref: "tool:tests/unverified-command",
        thread_id: "T-unverified-command",
        verbatim_env_names: &[],
    }
}

fn disabled_runtime(app_root: &Path) -> IsolationRuntime {
    write_policy(app_root, &IsolationPolicy::disabled_for_authoring());
    IsolationRuntime::load(app_root).unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn disabled_runs_a_system_surface_command_from_its_resolved_file() {
    let app_root = tempfile::tempdir().unwrap();
    let runtime = disabled_runtime(app_root.path());
    let project = tempfile::tempdir().unwrap();
    let lexical = "/bin/sh";
    let canonical = std::fs::canonicalize(lexical).unwrap();
    let mut launch = request(lexical, project.path());
    launch.args = vec!["-c".into(), "printf surface".into()];
    let applied = runtime
        .apply_with_provenance(launch, context(project.path(), &[]))
        .unwrap();
    assert_eq!(Path::new(&applied.request.cmd), canonical);
    if canonical != Path::new(lexical) {
        assert_eq!(applied.request.argv0.as_deref(), Some(lexical));
    }
    assert_eq!(applied.provenance.command_delivery, None);
    let result = lillux::run(applied.request);
    assert!(result.success, "stderr: {}", result.stderr);
    assert_eq!(result.stdout, "surface");
}

#[cfg(target_os = "linux")]
#[test]
fn disabled_runs_an_unverified_command_from_a_sealed_copy() {
    let app_root = tempfile::tempdir().unwrap();
    let runtime = disabled_runtime(app_root.path());
    let project = tempfile::tempdir().unwrap();
    let command = project.path().join("operator-tool");
    executable(&command, b"#!/bin/sh\nprintf sealed\n");
    let lexical = command.to_string_lossy().into_owned();
    let applied = runtime
        .apply_with_provenance(
            request(&lexical, project.path()),
            context(project.path(), &[]),
        )
        .unwrap();
    assert_ne!(applied.request.cmd, lexical);
    assert_eq!(applied.request.argv0.as_deref(), Some(lexical.as_str()));
    assert_eq!(
        applied.provenance.command_delivery,
        Some(IsolationCommandDelivery::SealedCopy)
    );
    std::fs::write(&command, b"#!/bin/sh\nprintf mutated\n").unwrap();
    let result = lillux::run(applied.request);
    assert!(result.success, "stderr: {}", result.stderr);
    assert_eq!(result.stdout, "sealed");
}

#[cfg(target_os = "linux")]
#[test]
fn disabled_refuses_unverified_node_and_bundle_code() {
    let app_root = tempfile::tempdir().unwrap();
    let runtime = disabled_runtime(app_root.path());
    let project = tempfile::tempdir().unwrap();
    let bundle = tempfile::tempdir().unwrap();
    let bundle_roots = [std::fs::canonicalize(bundle.path()).unwrap()];
    let bundle_command = bundle_roots[0].join("tool");
    executable(&bundle_command, b"#!/bin/sh\nprintf bundle\n");
    let node_command = std::fs::canonicalize(app_root.path()).unwrap().join("tool");
    executable(&node_command, b"#!/bin/sh\nprintf node\n");
    for command in [&bundle_command, &node_command] {
        let error = runtime
            .apply_with_provenance(
                request(&command.to_string_lossy(), project.path()),
                context(project.path(), &bundle_roots),
            )
            .err()
            .expect("node or bundle code with no verified identity must not launch");
        match error {
            EngineError::ExecutableNotPinned { reason, .. } => {
                assert_eq!(reason.code(), "executable_not_pinned_no_verified_identity")
            }
            other => panic!("expected the typed no-identity refusal, got {other}"),
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn disabled_refuses_a_missing_command_with_a_typed_step() {
    let app_root = tempfile::tempdir().unwrap();
    let runtime = disabled_runtime(app_root.path());
    let project = tempfile::tempdir().unwrap();
    let missing = project.path().join("absent");
    let error = runtime
        .apply_with_provenance(
            request(&missing.to_string_lossy(), project.path()),
            context(project.path(), &[]),
        )
        .err()
        .expect("a command that does not resolve must not launch");
    assert_eq!(step_of(&error), CommandCaptureStep::Resolve);
}

/// A bare command name is refused as enforced isolation refuses it, rather
/// than left to a PATH lookup at spawn.
#[cfg(target_os = "linux")]
#[test]
fn disabled_refuses_a_bare_command_name() {
    let app_root = tempfile::tempdir().unwrap();
    let runtime = disabled_runtime(app_root.path());
    let project = tempfile::tempdir().unwrap();
    let error = runtime
        .apply_with_provenance(request("sh", project.path()), context(project.path(), &[]))
        .err()
        .expect("a bare command name must not launch");
    assert_eq!(step_of(&error), CommandCaptureStep::NotAbsolute);
    assert!(
        error.to_string().contains("command_path_not_absolute"),
        "{error}"
    );
}

/// A command over the per-file ceiling is refused at the read step, as
/// enforced isolation refuses it.
#[cfg(target_os = "linux")]
#[test]
fn disabled_refuses_a_command_over_the_file_ceiling() {
    let app_root = tempfile::tempdir().unwrap();
    let mut policy = IsolationPolicy::disabled_for_authoring();
    policy.limits.verified_artifact_file_bytes = 8;
    write_policy(app_root.path(), &policy);
    let runtime = IsolationRuntime::load(app_root.path()).unwrap();
    let project = tempfile::tempdir().unwrap();
    let command = project.path().join("tool");
    executable(&command, b"#!/bin/sh\nprintf large\n");
    let error = runtime
        .apply_with_provenance(
            request(&command.to_string_lossy(), project.path()),
            context(project.path(), &[]),
        )
        .err()
        .expect("a command over the ceiling must not launch");
    assert_eq!(step_of(&error), CommandCaptureStep::Read);
}

/// Enforced isolation refuses a bare name with the same code.
#[test]
fn a_bare_name_is_refused_with_one_code() {
    let error = require_absolute_command(Path::new("python3")).unwrap_err();
    assert_eq!(step_of(&error), CommandCaptureStep::NotAbsolute);
    assert!(require_absolute_command(Path::new("/usr/bin/python3")).is_ok());
}

#[cfg(unix)]
mod system_command {
    use std::os::unix::fs::PermissionsExt as _;

    use super::super::{SystemCommand, inspect_system_command};

    #[test]
    fn a_file_others_can_write_is_changeable_and_is_not_hashed() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(dir.path()).unwrap().join("tool");
        std::fs::write(&path, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            inspect_system_command(&path, 1 << 20).unwrap(),
            SystemCommand::Changeable
        );
    }

    #[test]
    fn a_root_owned_file_is_hashed_from_its_opened_bytes() {
        // `/bin/sh` is root-owned and not writable by others on every host
        // this runs on; where it is not, the file is changeable and the
        // check names that instead.
        let Ok(path) = std::fs::canonicalize("/bin/sh") else {
            return;
        };
        let bytes = std::fs::read(&path).unwrap();
        match inspect_system_command(&path, 1 << 30).unwrap() {
            SystemCommand::Fixed { digest } => assert_eq!(digest, lillux::sha256_hex(&bytes)),
            SystemCommand::Changeable => {}
            SystemCommand::TooLarge => panic!("the shell is far below the ceiling"),
        }
        // A ceiling below its size is named, not read.
        if matches!(
            inspect_system_command(&path, 1 << 30).unwrap(),
            SystemCommand::Fixed { .. }
        ) {
            assert_eq!(
                inspect_system_command(&path, 0).unwrap(),
                SystemCommand::TooLarge
            );
        }
    }

    #[test]
    fn a_missing_file_is_refused_not_passed() {
        let error = inspect_system_command(std::path::Path::new("/nonexistent/ryeos-tool"), 1024)
            .unwrap_err();
        assert!(format!("{error}").contains("cannot be opened"), "{error}");
    }
}
