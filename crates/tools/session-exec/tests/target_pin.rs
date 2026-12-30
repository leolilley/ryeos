//! The bridge starts its target only if the open file carries the digest the
//! node delivered, and the program it becomes does not inherit that digest.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const VARIABLE: &str = "RYEOS_SESSION_EXEC_TARGET_SHA256";
const SCRIPT: &[u8] = b"#!/bin/sh\necho ran:${RYEOS_SESSION_EXEC_TARGET_SHA256:-absent}\n";

struct Workspace(PathBuf);

impl Workspace {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "session-exec-pin-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("tree")).unwrap();
        Self(root)
    }

    fn write_target(&self, bytes: &[u8]) {
        let path = self.0.join("tree/run");
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn run(&self, target: &str, digest: Option<&str>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ryeos-session-exec"));
        command
            .current_dir(&self.0)
            .arg(target)
            .env_remove(VARIABLE);
        if let Some(digest) = digest {
            command.env(VARIABLE, digest);
        }
        command.output().unwrap()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn digest(bytes: &[u8]) -> String {
    lillux::Sha256Digest::of(bytes).to_string()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn a_target_with_the_delivered_digest_runs_and_does_not_inherit_it() {
    let workspace = Workspace::new("match");
    workspace.write_target(SCRIPT);
    let output = workspace.run("tree/run", Some(&digest(SCRIPT)));
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "ran:absent\n");
}

#[test]
fn a_planted_swap_is_refused_before_anything_runs() {
    let workspace = Workspace::new("swap");
    workspace.write_target(b"#!/bin/sh\necho planted\n");
    let output = workspace.run("tree/run", Some(&digest(SCRIPT)));
    assert_eq!(output.status.code(), Some(126));
    assert!(
        stderr(&output).contains("program_digest_mismatch"),
        "{}",
        stderr(&output)
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn a_missing_or_malformed_digest_is_refused() {
    let workspace = Workspace::new("missing");
    workspace.write_target(SCRIPT);
    let output = workspace.run("tree/run", None);
    assert_eq!(output.status.code(), Some(126));
    assert!(
        stderr(&output).contains("program_pin_missing"),
        "{}",
        stderr(&output)
    );
    let output = workspace.run("tree/run", Some("not-a-digest"));
    assert_eq!(output.status.code(), Some(126));
    assert!(
        stderr(&output).contains("program_pin_malformed"),
        "{}",
        stderr(&output)
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn a_symlink_out_of_the_workspace_is_still_refused() {
    let workspace = Workspace::new("symlink");
    let outside = std::env::temp_dir().join(format!("session-exec-outside-{}", std::process::id()));
    std::fs::write(&outside, SCRIPT).unwrap();
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(Path::new(&outside), workspace.0.join("tree/run")).unwrap();
    let output = workspace.run("tree/run", Some(&digest(SCRIPT)));
    let _ = std::fs::remove_file(&outside);
    assert_eq!(output.status.code(), Some(126));
    assert!(
        stderr(&output).contains("outside the admitted workspace"),
        "{}",
        stderr(&output)
    );
    assert!(output.stdout.is_empty());
}
