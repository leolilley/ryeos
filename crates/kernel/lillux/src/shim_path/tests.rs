use super::*;
use std::os::unix::fs::PermissionsExt as _;

struct Host {
    root: tempfile::TempDir,
    marker: PathBuf,
}

impl Host {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let marker = root.path().join("shim-was-executed");
        Host { root, marker }
    }

    fn home(&self) -> PathBuf {
        self.root.path().join("home")
    }

    fn environment(&self) -> ShimEnvironment {
        ShimEnvironment {
            home: self.home(),
            ..ShimEnvironment::default()
        }
    }

    fn write(&self, path: &Path, text: &str, executable: bool) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
        if executable {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    /// A shim that records its own execution and a real binary behind it.
    fn shim(&self, shims: &Path, name: &str, header: &str) {
        let script = format!("#!/bin/sh\n{header}\ntouch '{}'\n", self.marker.display());
        self.write(&shims.join(name), &script, true);
    }
}

fn real_directory(host: &Host, relative: &str) -> PathBuf {
    host.home().join(relative)
}

#[test]
fn a_planted_asdf_shim_resolves_to_the_installed_binary_without_running() {
    let host = Host::new();
    let env = host.environment();
    let data = host.home().join(".asdf");
    host.shim(&data.join("shims"), "node", "# asdf-plugin: nodejs 20.1.0");
    host.write(&data.join("installs/nodejs/20.1.0/bin/node"), "", true);
    host.write(
        &host.home().join(".tool-versions"),
        "nodejs 20.1.0\n",
        false,
    );
    let captured = capture_path(&format!("{}:/usr/bin", data.join("shims").display()), &env);
    assert_eq!(
        captured.path,
        format!(
            "{}:/usr/bin",
            data.join("installs/nodejs/20.1.0/bin").display()
        )
    );
    assert!(!host.marker.exists(), "the shim was executed");
}

#[test]
fn a_planted_mise_shim_resolves_to_the_installed_binary_without_running() {
    let host = Host::new();
    let env = host.environment();
    let shims = host.home().join(".local/share/mise/shims");
    host.shim(&shims, "python", "");
    host.write(
        &host.home().join(".config/mise/config.toml"),
        "[settings]\nexperimental = true\n\n[tools]\npython = \"3.12.1\"\nnode = [\"20.1.0\", \"18.0.0\"]\n",
        false,
    );
    host.write(
        &host
            .home()
            .join(".local/share/mise/installs/python/3.12.1/bin/python"),
        "",
        true,
    );
    let captured = capture_path(&shims.display().to_string(), &env);
    assert_eq!(
        captured.path,
        real_directory(&host, ".local/share/mise/installs/python/3.12.1/bin")
            .display()
            .to_string()
    );
    assert!(!host.marker.exists(), "the shim was executed");
}

#[test]
fn a_planted_proto_shim_resolves_to_the_installed_binary_without_running() {
    let host = Host::new();
    let env = host.environment();
    let shims = host.home().join(".proto/shims");
    host.shim(&shims, "node", "");
    host.write(
        &host.home().join(".proto/.prototools"),
        "[tools]\nnode = { version = \"20.1.0\" }\n",
        false,
    );
    host.write(
        &host.home().join(".proto/tools/node/20.1.0/bin/node"),
        "",
        true,
    );
    let captured = capture_path(&shims.display().to_string(), &env);
    assert_eq!(
        captured.path,
        real_directory(&host, ".proto/tools/node/20.1.0/bin")
            .display()
            .to_string()
    );
    assert!(!host.marker.exists(), "the shim was executed");
}

#[test]
fn a_shim_whose_global_default_is_not_an_exact_installed_version_is_left_out_and_named() {
    for version in [
        "latest",
        "lts",
        "system",
        "^20",
        "20",
        "ref:main",
        "path:/opt/node",
        "9.9.9",
    ] {
        let host = Host::new();
        let env = host.environment();
        let data = host.home().join(".asdf");
        host.shim(&data.join("shims"), "node", "# asdf-plugin: nodejs 20.1.0");
        host.write(&data.join("installs/nodejs/20.1.0/bin/node"), "", true);
        host.write(
            &host.home().join(".tool-versions"),
            &format!("nodejs {version}\n"),
            false,
        );
        let captured = capture_path(&data.join("shims").display().to_string(), &env);
        // "20" has no installed directory of that exact name, so it is no
        // more resolvable than an alias.
        assert_eq!(captured.path, "", "{version} was guessed");
        assert!(
            captured.notes.iter().any(|note| matches!(
                note,
                PathNote::UnresolvedShim { manager: "asdf", shim, .. } if shim == "node"
            )),
            "{version} was not named"
        );
        assert!(!host.marker.exists());
    }
}

#[test]
fn a_manager_without_a_readable_global_file_leaves_its_shims_out_and_named() {
    let host = Host::new();
    let env = host.environment();
    let shims = host.home().join(".proto/shims");
    host.shim(&shims, "node", "");
    let captured = capture_path(&shims.display().to_string(), &env);
    assert_eq!(captured.path, "");
    assert!(captured.notes.iter().any(|note| matches!(
        note,
        PathNote::UnresolvedShim { manager: "proto", reason, .. } if reason.contains("global version file")
    )));
}

#[test]
fn an_asdf_shim_takes_its_version_from_the_global_default_not_from_its_own_list() {
    let host = Host::new();
    let env = host.environment();
    let data = host.home().join(".asdf");
    host.shim(
        &data.join("shims"),
        "node",
        "# asdf-plugin: nodejs 18.0.0\n# asdf-plugin: nodejs 20.1.0",
    );
    host.write(&data.join("installs/nodejs/18.0.0/bin/node"), "", true);
    host.write(&data.join("installs/nodejs/20.1.0/bin/node"), "", true);
    host.write(
        &host.home().join(".tool-versions"),
        "nodejs 20.1.0\n",
        false,
    );
    let captured = capture_path(&data.join("shims").display().to_string(), &env);
    assert_eq!(
        captured.path,
        data.join("installs/nodejs/20.1.0/bin")
            .display()
            .to_string()
    );
}

#[test]
fn empty_relative_and_repeated_entries_are_dropped_and_a_missing_directory_is_flagged() {
    let host = Host::new();
    let env = host.environment();
    let present = host.root.path().join("bin");
    std::fs::create_dir_all(&present).unwrap();
    let missing = host.root.path().join("later");
    let value = format!(
        ":relative/bin:{}:{}:{}",
        present.display(),
        present.display(),
        missing.display()
    );
    let captured = capture_path(&value, &env);
    assert_eq!(
        captured.path,
        format!("{}:{}", present.display(), missing.display())
    );
    let dropped: Vec<&str> = captured
        .notes
        .iter()
        .filter_map(|note| match note {
            PathNote::Dropped { reason, .. } => Some(*reason),
            _ => None,
        })
        .collect();
    assert_eq!(
        dropped,
        [
            "empty entry names the current directory",
            "relative entry",
            "repeated entry"
        ]
    );
    assert!(
        captured
            .notes
            .contains(&PathNote::MissingDirectory(missing))
    );
}

#[test]
fn a_shim_name_that_could_leave_its_directory_is_never_followed() {
    assert!(!plain_name(".."));
    assert!(!plain_name("a/b"));
    assert!(plain_name("node"));
}

#[test]
fn a_shim_directory_that_cannot_be_read_is_left_out_and_named() {
    let host = Host::new();
    let env = host.environment();
    let shims = host.home().join(".proto/shims");
    // Planted as a file, so listing it as a directory fails.
    host.write(&shims, "not a directory", false);
    let captured = capture_path(&format!("{}:/usr/bin", shims.display()), &env);
    assert_eq!(captured.path, "/usr/bin");
    assert!(captured.notes.iter().any(|note| matches!(
        note,
        PathNote::UnresolvedShim { manager: "proto", shim, reason }
            if shim == &shims.display().to_string() && reason.contains("cannot be read")
    )));
}
