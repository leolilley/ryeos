//! A process Lillux execs inherits no key, vault, agent socket or secret
//! variable from the process that spawns it. The parent holds decoys of each
//! kind (open files and a listening socket, and secret-named variables in its
//! own environment); the exec'd child reports its own descriptor table and
//! environment, which must contain none of them.
//!
//! Only one test lives in this binary, so installing the decoy variables
//! cannot race another thread's environment access.

#![cfg(target_os = "linux")]

use std::os::unix::net::UnixListener;

use lillux::{SubprocessRequest, spawn_awaiting_attachment};

/// Secret and unlock variables a node process may carry, planted in the
/// parent's environment.
const SECRET_VARIABLES: &[&str] = &[
    "RYEOS_SECRET",
    "RYEOS_PROJECT_SECRET",
    "RYEOS_SESSION_SECRET_FD",
    "RYEOS_CLIENT_KEY",
    "RYEOS_TOKEN",
    "RYEOS_NODE_UNLOCK_PASSPHRASE",
    "RYEOS_UNLOCK_SOCKET",
    "SSH_AUTH_SOCK",
];

/// Names of key, vault and agent paths the parent holds open.
const FORBIDDEN_PATH_FRAGMENTS: &[&str] = &[
    ".ryeos/node/identity",
    ".pem",
    "signing",
    "vault",
    "unlock",
    "agent",
];

#[test]
fn exec_image_holds_no_key_vault_agent_descriptor_or_secret_variable() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    let identity = root.join(".ryeos/node/identity");
    std::fs::create_dir_all(&identity).unwrap();
    let vault = root.join("vault");
    std::fs::create_dir_all(&vault).unwrap();
    // Held open by the parent for the whole spawn.
    let _held = [
        std::fs::File::create(identity.join("node-key.pem")).unwrap(),
        std::fs::File::create(identity.join("signing-key")).unwrap(),
        std::fs::File::create(vault.join("secrets.db")).unwrap(),
        std::fs::File::create(root.join("unlock-holder")).unwrap(),
    ];
    let agent_socket = root.join("agent.sock");
    let _agent = UnixListener::bind(&agent_socket).unwrap();
    for name in SECRET_VARIABLES {
        // SAFETY: this binary has a single test, so no other thread reads or
        // writes the environment while it runs.
        unsafe { std::env::set_var(name, agent_socket.display().to_string()) };
    }

    let script = concat!(
        "for entry in /proc/$$/fd/*; do readlink \"$entry\"; done; ",
        "echo ---; ",
        "tr '\\0' '\\n' < /proc/$$/environ",
    );
    let pending = spawn_awaiting_attachment(SubprocessRequest {
        cmd: "/bin/sh".to_string(),
        argv0: None,
        args: vec!["-c".to_string(), script.to_string()],
        cwd: None,
        envs: vec![("PATH".to_string(), "/usr/bin:/bin".to_string())],
        stdin_data: None,
        timeout: 30.0,
        limits: None,
        inherited_fds: Vec::new(),
        inherited_fd_mappings: Vec::new(),
        supervised_status: None,
    })
    .expect("spawn awaiting attachment");
    let result = pending
        .release_after_attachment()
        .expect("release after attachment")
        .wait();
    assert!(result.success, "stderr: {}", result.stderr);

    let (descriptors, environment) = result
        .stdout
        .split_once("---\n")
        .expect("the child reports both tables");

    let root_text = root.display().to_string();
    for target in descriptors.lines() {
        assert!(
            !target.contains(&root_text),
            "descriptor resolves under the parent's node tree: {target}"
        );
        for fragment in FORBIDDEN_PATH_FRAGMENTS {
            assert!(
                !target.contains(fragment),
                "descriptor resolves to a {fragment} path: {target}"
            );
        }
        assert!(
            !target.starts_with("socket:"),
            "descriptor is a socket: {target}"
        );
    }

    let names: Vec<&str> = environment
        .lines()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name))
        .collect();
    for secret in SECRET_VARIABLES {
        assert!(
            !names.contains(secret),
            "secret variable {secret} crossed the exec"
        );
    }
    // Only the declared variable, plus what the shell itself adds.
    for name in &names {
        assert!(
            ["PATH", "PWD", "OLDPWD", "SHLVL", "_"].contains(name),
            "unexpected variable in the exec'd environment: {name}"
        );
    }
    assert!(
        !environment.contains(&root_text),
        "the exec'd environment names the parent's node tree"
    );
}
