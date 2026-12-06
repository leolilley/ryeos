//! A non-interactive `ryeos init` seals every key it generates under a
//! platform unlock source, and the daemon opens them with the same source.
//!
//! Real `ryeos` and `ryeosd` processes: init with `--platform-unlock-file`
//! writes the operator, node, authoring and vault key files with one
//! `supplied_secret` slot each and reports them `platform_held`; `ryeos start
//! --platform-unlock-file` brings the daemon up, which opens all of them. An
//! init with no source, a weak, loose, linked or in-root source writes nothing.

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
