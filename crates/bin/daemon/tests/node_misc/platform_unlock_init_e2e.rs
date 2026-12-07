//! A non-interactive `ryeos init` seals every key it generates under a
//! platform unlock source, and the daemon opens them with the same source.
//!
//! Real `ryeos` and `ryeosd` processes: init with `--platform-unlock-file`
//! writes the operator, node, authoring and vault key files with one
//! `supplied_secret` slot each and reports them `platform_held`; `ryeos start
//! --platform-unlock-file` brings the daemon up, which opens all of them. An
//! init with no source, a weak, loose, linked or in-root source writes nothing.
//! A daemon started with the arguments a host-runtime binding derives, under
//! the cleared environment of a controller launch, opens its platform-held
//! keys when the binding's `platform_unlock_file` names the platform file.

use ryeosd::test_support as common;

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SUBSTRATE_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind a probe port")
        .local_addr()
        .expect("probe address")
        .port()
}

struct Rig {
    _scratch: tempfile::TempDir,
    app_root: PathBuf,
    home: PathBuf,
    port: u16,
    socket: PathBuf,
}

impl Rig {
    fn new() -> Self {
        let scratch = tempfile::tempdir().expect("scratch directory");
        let home = scratch.path().join("home");
        std::fs::create_dir(&home).expect("home");
        Self {
            app_root: scratch.path().join("node"),
            socket: scratch.path().join("node.sock"),
            home,
            port: free_port(),
            _scratch: scratch,
        }
    }

    fn command(&self, arguments: &[&OsStr]) -> Command {
        let mut command = Command::new(common::ryeos_binary());
        command
            .args(arguments)
            .env("HOME", &self.home)
            .env("RYEOS_APP_ROOT", &self.app_root)
            .env("RYEOSD_BIN", common::ryeosd_binary())
            .stdin(std::process::Stdio::null());
        command
    }

    fn init(&self, source: Option<&Path>) -> Output {
        let bundles = common::workspace_root().join("bundles");
        let trust = common::workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml");
        let bind = format!("127.0.0.1:{}", self.port);
        let mut command = self.command(&[]);
        command
            .args(["init", "--non-interactive", "--app-root"])
            .arg(&self.app_root)
            .arg("--source")
            .arg(&bundles)
            .args(["--node-profile", "core", "--host-class", "local"])
            .arg("--trust-file")
            .arg(&trust)
            .args(["--substrate-image-digest", SUBSTRATE_DIGEST])
            .args(["--substrate-protocol", "1", "--bind", &bind])
            .arg("--uds-path")
            .arg(&self.socket);
        if let Some(source) = source {
            command.arg("--platform-unlock-file").arg(source);
        }
        command.output().expect("run ryeos init")
    }

    fn assert_nothing_written(&self, what: &str) {
        let written = !self.app_root.exists()
            || std::fs::read_dir(&self.app_root)
                .expect("read the app root")
                .next()
                .is_some();
        assert!(!written, "{what}: the refused init wrote into the app root");
    }
}

fn write_source(path: &Path, bytes: &[u8], mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, bytes).expect("write source");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("source mode");
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A host-runtime binding for the rig's node whose platform unlock source is
/// `source` (null when `None`). Only the daemon arguments are taken from it,
/// so the placement fields are fixed stand-ins.
fn host_runtime_binding(
    app_root: &Path,
    source: Option<&Path>,
) -> ryeos_node::host_runtime::HostRuntimeBinding {
    serde_json::from_value(serde_json::json!({
        "schema_version": ryeos_node::host_runtime::HOST_RUNTIME_BINDING_SCHEMA_VERSION,
        "app_root": app_root,
        "app_root_identity": {"filesystem": {"device": 1}, "inode": 2},
        "node_fingerprint": "a".repeat(64),
        "account": {"implementation": "unix", "uid": 1000, "gid": 1000},
        "node_resources": {"maximum_memory_bytes": 268435456, "maximum_processes": 64},
        "controller_reserve_bytes": 67108864,
        "process_scopes": {
            "version": 3,
            "backend": {"implementation": "linux_cgroup_v2", "parent": "/scope"}
        },
        "platform_unlock_file": source,
    }))
    .expect("host-runtime binding")
}

/// Start `ryeosd` with exactly `arguments` and the cleared environment a host
/// runtime's controller launch gives it, and wait until it answers its health
/// as an unlocked node. A locked node refuses that method, so it never counts.
fn start_host_runtime_daemon(rig: &Rig, arguments: &[String]) -> std::process::Child {
    let log_path = rig.home.join("ryeosd-host-runtime.log");
    let log = std::fs::File::create(&log_path).expect("daemon log");
    let mut child = Command::new(common::ryeosd_binary())
        .args(arguments)
        .env_clear()
        .env("HOME", &rig.home)
        .env("HOSTNAME", "testhost")
        .env("RUST_MIN_STACK", "4194304")
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone().expect("daemon log"))
        .stderr(log)
        .spawn()
        .expect("spawn ryeosd");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        if let Some(status) = child.try_wait().expect("poll ryeosd") {
            panic!(
                "ryeosd exited ({status}): {}",
                std::fs::read_to_string(&log_path).unwrap_or_default()
            );
        }
        if runtime
            .block_on(ryeos_node::node_unlock::daemon_health(&rig.socket))
            .is_some()
        {
            return child;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let locked = runtime.block_on(ryeos_node::node_unlock::daemon_is_locked(&rig.socket));
            panic!(
                "ryeosd did not answer its health (serving locked: {locked}): {}",
                std::fs::read_to_string(&log_path).unwrap_or_default()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

fn stop_host_runtime_daemon(rig: &Rig, mut child: std::process::Child) {
    let _ = rig
        .command(&[
            OsStr::new("stop"),
            OsStr::new("--app-root"),
            rig.app_root.as_os_str(),
        ])
        .output();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while std::time::Instant::now() < deadline {
        if child.try_wait().expect("poll ryeosd").is_some() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn doctor_output(rig: &Rig) -> String {
    let doctor = rig
        .command(&[
            OsStr::new("node"),
            OsStr::new("doctor"),
            OsStr::new("--app-root"),
            rig.app_root.as_os_str(),
        ])
        .output()
        .expect("run ryeos node doctor");
    format!(
        "{}{}",
        String::from_utf8_lossy(&doctor.stdout),
        stderr(&doctor)
    )
}

#[test]
fn a_host_runtime_binding_naming_the_platform_unlock_file_starts_the_node_unlocked() {
    let rig = Rig::new();
    let source = rig.home.join("platform-unlock");
    write_source(&source, &[b'h'; 64], 0o600);
    let init = rig.init(Some(&source));
    assert!(init.status.success(), "init failed: {}", stderr(&init));

    // A null source gives the daemon only its app root.
    let locked = host_runtime_binding(&rig.app_root, None);
    assert_eq!(
        locked.daemon_arguments().expect("daemon arguments"),
        ["--app-root".to_owned(), rig.app_root.display().to_string()]
    );

    // The binding names the platform file: the daemon opens the platform slot
    // and starts unlocked, with no flag or variable of its own.
    let named = host_runtime_binding(&rig.app_root, Some(&source));
    let arguments = named.daemon_arguments().expect("daemon arguments");
    assert_eq!(
        arguments[arguments.len() - 2..],
        [
            "--platform-unlock-file".to_owned(),
            source.display().to_string()
        ]
    );
    let child = start_host_runtime_daemon(&rig, &arguments);
    let doctor = doctor_output(&rig);
    stop_host_runtime_daemon(&rig, child);
    assert!(
        !doctor.contains("the node is locked"),
        "the node started locked: {doctor}"
    );
}

#[test]
fn an_init_without_a_usable_source_is_refused_and_writes_nothing() {
    let rig = Rig::new();
    let outside = rig.home.join("secrets");
    std::fs::create_dir(&outside).expect("secrets directory");

    let none = rig.init(None);
    assert!(!none.status.success());
    assert!(
        stderr(&none).contains("init_unlock_source_required"),
        "{}",
        stderr(&none)
    );
    assert!(stderr(&none).contains("--platform-unlock-file"));
    rig.assert_nothing_written("no source");

    let short = outside.join("short");
    write_source(&short, &[b'k'; 31], 0o600);
    let weak = rig.init(Some(&short));
    assert!(
        stderr(&weak).contains("init_unlock_source_weak"),
        "{}",
        stderr(&weak)
    );
    rig.assert_nothing_written("31-byte source");

    let loose = outside.join("loose");
    write_source(&loose, &[b'k'; 48], 0o640);
    let group_readable = rig.init(Some(&loose));
    assert!(
        stderr(&group_readable).contains("init_unlock_source_refused: reason=mode_not_0600"),
        "{}",
        stderr(&group_readable)
    );
    rig.assert_nothing_written("0640 source");

    let real = outside.join("real");
    write_source(&real, &[b'k'; 48], 0o600);
    let link = outside.join("link");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    let linked = rig.init(Some(&link));
    assert!(
        stderr(&linked).contains("init_unlock_source_refused: reason=symlink"),
        "{}",
        stderr(&linked)
    );
    rig.assert_nothing_written("symlinked source");

    std::fs::create_dir(&rig.app_root).expect("app root");
    let inside = rig.app_root.join("secret");
    write_source(&inside, &[b'k'; 48], 0o600);
    let in_root = rig.init(Some(&inside));
    assert!(
        stderr(&in_root).contains("init_unlock_source_refused: reason=inside_excluded_root"),
        "{}",
        stderr(&in_root)
    );
    assert_eq!(
        std::fs::read_dir(&rig.app_root).unwrap().count(),
        1,
        "only the source itself is in the app root"
    );
}

#[test]
fn an_init_under_a_platform_source_seals_every_key_and_the_daemon_opens_them() {
    let rig = Rig::new();
    let source = rig.home.join("platform-unlock");
    write_source(&source, &[b'p'; 64], 0o600);

    let output = {
        let mut command = rig.command(&[]);
        let bundles = common::workspace_root().join("bundles");
        let trust = common::workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml");
        command
            .args(["init", "--non-interactive", "--json", "--app-root"])
            .arg(&rig.app_root)
            .arg("--source")
            .arg(&bundles)
            .args(["--node-profile", "core", "--host-class", "local"])
            .arg("--trust-file")
            .arg(&trust)
            .args(["--substrate-image-digest", SUBSTRATE_DIGEST])
            .args(["--substrate-protocol", "1", "--bind"])
            .arg(format!("127.0.0.1:{}", rig.port))
            .arg("--uds-path")
            .arg(&rig.socket)
            .arg("--platform-unlock-file")
            .arg(&source);
        command.output().expect("run ryeos init")
    };
    assert!(output.status.success(), "init failed: {}", stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("init report");
    for key in ["operator", "node", "authoring", "vault"] {
        assert_eq!(report["key_protection"][key], "platform_held", "{key}");
    }

    let runtime = ryeos_engine::roots::RuntimeRoot::new(rig.app_root.clone());
    let key_files = [
        runtime.operator_signing_key_path(),
        runtime.node_signing_key_path(),
        runtime.authoring_signing_key_path(),
        rig.app_root.join(".ryeos/node/vault/private_key.pem"),
    ];
    for path in &key_files {
        let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let header = lillux::crypto::key_file::read_header(&bytes).expect("key-file header");
        assert_eq!(header.slot_kinds, ["supplied_secret"], "{}", path.display());
    }

    // A command-line process opens the node's keys under the recorded source
    // with no flag and no environment variable: the doctor reads the node
    // identity and the bundle registrations, which a locked key would refuse.
    let doctor = rig
        .command(&[
            OsStr::new("node"),
            OsStr::new("doctor"),
            OsStr::new("--app-root"),
            rig.app_root.as_os_str(),
        ])
        .output()
        .expect("run ryeos node doctor");
    let doctor_output = format!(
        "{}{}",
        String::from_utf8_lossy(&doctor.stdout),
        stderr(&doctor)
    );
    assert!(
        !doctor_output.contains("key_file_locked"),
        "the doctor found a locked key: {doctor_output}"
    );
    let started = rig
        .command(&[
            OsStr::new("start"),
            OsStr::new("--app-root"),
            rig.app_root.as_os_str(),
        ])
        .arg("--platform-unlock-file")
        .arg(&source)
        .output()
        .expect("run ryeos start");
    assert!(
        started.status.success(),
        "start failed: {}",
        stderr(&started)
    );
    let stopped = rig
        .command(&[
            OsStr::new("stop"),
            OsStr::new("--app-root"),
            rig.app_root.as_os_str(),
        ])
        .output()
        .expect("run ryeos stop");
    assert!(
        stopped.status.success(),
        "stop failed: {}",
        stderr(&stopped)
    );

    // Init recorded the path (and kind) beside the node identity, so a start
    // with no flag and no environment variable finds the source and reaches
    // ready.
    assert_eq!(report["key_protection"]["source_kind"], "local_file");
    assert_eq!(report["platform_unlock"]["kind"], "local_file");
    assert!(
        report["platform_unlock"]["notice"]
            .as_str()
            .is_some_and(|notice| notice.contains("cannot be recovered")),
        "{report}"
    );
    let restarted = rig
        .command(&[
            OsStr::new("start"),
            OsStr::new("--app-root"),
            rig.app_root.as_os_str(),
        ])
        .output()
        .expect("run ryeos start without a source");
    assert!(
        restarted.status.success(),
        "start from the recorded source failed: {}",
        stderr(&restarted)
    );
    let stopped_again = rig
        .command(&[
            OsStr::new("stop"),
            OsStr::new("--app-root"),
            rig.app_root.as_os_str(),
        ])
        .output()
        .expect("run ryeos stop");
    assert!(
        stopped_again.status.success(),
        "stop failed: {}",
        stderr(&stopped_again)
    );
}
