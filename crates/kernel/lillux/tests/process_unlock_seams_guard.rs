//! Source guards for the process unlock and its test-only hand-off.
//!
//! - Only the named unlock sources may install the process unlock. The one
//!   production source for a person key is the terminal password prompt; the
//!   wallet agent opens key files with an explicit unlock value and installs
//!   nothing. The test-support installers are named.
//! - The descriptor adoption that lets a spawned process open the harness's
//!   key files exists only for `cfg(any(test, feature = "test-support"))`, and
//!   nothing in it reads secret bytes from the environment.
//! - No crate enables `lillux/test-support` in its normal dependencies.

use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap()
}

fn files_with_extension(dir: &Path, extension: &str, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "target" && !name.starts_with('.') {
                files_with_extension(&path, extension, out);
            }
        } else if name.ends_with(extension) {
            out.push(path);
        }
    }
}

fn relative(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

#[test]
fn only_pinned_sites_install_the_process_unlock() {
    let root = workspace_root();
    let mut files = Vec::new();
    files_with_extension(&root.join("crates"), ".rs", &mut files);
    let this = root.join("crates/kernel/lillux/tests/process_unlock_seams_guard.rs");
    let install = ["install_process", "_unlock("].concat();
    let ensure = ["ensure_process_random", "_supplied_secret("].concat();
    let mut installing = Vec::new();
    let mut ensuring = Vec::new();
    for file in files {
        if file == this {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        if text.contains(&install) {
            installing.push(relative(&root, &file));
        }
        if text.contains(&ensure) {
            ensuring.push(relative(&root, &file));
        }
    }
    installing.sort();
    ensuring.sort();
    // The definition (and the test-support installer beside it), the
    // person-key password prompt, the platform unlock source's named installer
    // (the secret a platform's secret store provides, sealing the node's own
    // keys), and the test-only descriptor adoption. The node unlock holder is
    // the only further source that may be added here.
    assert_eq!(
        installing,
        [
            "crates/clients/transport/src/wallet/prompt.rs",
            "crates/kernel/lillux/src/crypto/key_file.rs",
            "crates/kernel/lillux/src/crypto/platform_unlock.rs",
            "crates/kernel/lillux/src/crypto/test_unlock.rs",
        ]
    );
    // The agent is the other person-key unlock source. It holds each key
    // under the password its own `unlock` request carried, as an explicit
    // value, so two keys under two passwords can both be held; it never
    // installs process-wide unlock material.
    let agent = std::fs::read_to_string(root.join("crates/bin/cli/src/agent.rs")).unwrap();
    assert!(!agent.contains(&install));
    assert!(agent.contains("Unlock::none().with_password("));
    // The random test installer is Lillux-internal and test-only.
    for path in &ensuring {
        assert!(path.starts_with("crates/kernel/lillux/src/"), "{path}");
    }
}

/// The named installer of the platform unlock source is called from exactly
/// one place: the node layer's source checks, which the CLI's init and the
/// daemon's start both go through. The process unlock is never a password: the
/// operator key's password slot is opened with an explicit unlock value.
#[test]
fn only_the_node_layer_calls_the_named_unlock_installer() {
    let root = workspace_root();
    let mut files = Vec::new();
    files_with_extension(&root.join("crates"), ".rs", &mut files);
    let platform = ["install_platform_held", "_unlock("].concat();
    let mut callers = Vec::new();
    for file in files {
        let rel = relative(&root, &file);
        if rel == "crates/kernel/lillux/tests/process_unlock_seams_guard.rs"
            || rel == "crates/kernel/lillux/src/crypto/platform_unlock.rs"
        {
            continue;
        }
        if std::fs::read_to_string(&file).unwrap().contains(&platform) {
            callers.push(rel);
        }
    }
    callers.sort();
    assert_eq!(callers, ["crates/daemon/ryeos-node/src/platform_unlock.rs"]);
}

/// The calls that unseal or load a signing key: the one loader, its
/// explicit-unlock and pinned-file forms, the node identity loaders, and the
/// key-file open.
const KEY_LOADERS: [&str; 7] = [
    "load_signing_key(",
    "load_signing_key_with(",
    "load_signing_key_from_pinned_file(",
    "NodeIdentity::load(",
    "NodeIdentity::load_from_pinned_file(",
    "key_file::open(",
    "key_file::open_path(",
];

/// The callers in the daemon's crates that load an operator or publisher key,
/// by file and function. Every one is reached only from the command-line
/// tool or from a tool binary, never from the daemon's start or its serving
/// paths. The acting operator key loader (`load_acting_operator_key`, which
/// `ryeos setup` signs the model route through) is the engine's own selector
/// and is not one of the loader calls scanned here. A byte-for-byte copy of
/// a sealed key file (the credential backup) is not an open and is not listed.
const OPERATOR_OR_PUBLISHER_KEY_CALLERS: [(&str, &str); 6] = [
    // Init under the operator's own command creates or loads the operator key
    // (InitAuthority::OperatorProcess, the command-line tool only).
    (
        "crates/daemon/ryeos-node/src/init.rs",
        "load_or_create_operator_key",
    ),
    // The CLI's stopped-node offline signer.
    (
        "crates/daemon/ryeos-node/src/bundle_set_update.rs",
        "prepare_offline_deployment_selection",
    ),
    // `ryeos node operator rotate` resumes an interrupted rotation.
    (
        "crates/daemon/ryeos-node/src/key_rotation.rs",
        "staged_key_is_the_applied_operator",
    ),
    // The stopped-node bundle-set update request the CLI signs.
    (
        "crates/daemon/ryeos-api/src/remote/bundle_set_update.rs",
        "load",
    ),
    // A fixture helper compiled only with the test-support feature.
    (
        "crates/engine/ryeos-node-runtime/src/operator_identity.rs",
        "load_operator",
    ),
    // The publish tool's publisher key loader (core-tools), not the daemon.
    (
        "crates/engine/ryeos-engine/src/authority/trust/known_public.rs",
        "load_publisher_signing_key",
    ),
];

fn function_name(line: &str) -> Option<String> {
    let mut text = line.trim_start();
    for _ in 0..2 {
        for prefix in ["pub(crate) ", "pub(super) ", "pub ", "async "] {
            if let Some(rest) = text.strip_prefix(prefix) {
                text = rest;
            }
        }
    }
    let rest = text.strip_prefix("fn ")?;
    Some(
        rest.chars()
            .take_while(|character| character.is_alphanumeric() || *character == '_')
            .collect(),
    )
}

/// Every loader call in `text` (up to its test module) whose own lines or
/// function name mention an operator or a publisher, as `(line, function)`.
fn operator_or_publisher_loads(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let end = lines
        .iter()
        .enumerate()
        .position(|(index, line)| {
            line.starts_with("#[cfg(test)]")
                && lines
                    .get(index + 1)
                    .is_some_and(|next| next.starts_with("mod "))
        })
        .unwrap_or(lines.len());
    let mut function = String::new();
    let mut hits = Vec::new();
    for index in 0..end {
        if let Some(name) = function_name(lines[index]) {
            function = name;
        }
        if !KEY_LOADERS
            .iter()
            .any(|loader| lines[index].contains(loader))
        {
            continue;
        }
        let from = index.saturating_sub(1);
        let to = (index + 4).min(end);
        let window = format!("{} {function}", lines[from..to].join(" ")).to_lowercase();
        if window.contains("operator") || window.contains("publisher") {
            hits.push((index + 1, function.clone()));
        }
    }
    hits
}

fn daemon_linked_source_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    files_with_extension(&root.join("crates"), ".rs", &mut files);
    files
        .into_iter()
        .filter(|file| {
            let rel = relative(root, file);
            let name = file.file_name().unwrap().to_string_lossy().into_owned();
            ![
                "crates/bin/cli/",
                "crates/clients/",
                "crates/tools/",
                "crates/kernel/lillux/",
            ]
            .iter()
            .any(|prefix| rel.starts_with(prefix))
                && !rel.contains("/tests/")
                && !rel.contains("/test_support")
                && !rel.contains("/src/bin/")
                && name != "tests.rs"
                && !name.ends_with("_tests.rs")
        })
        .collect()
}

/// `ryeosd` never unseals or loads the operator key or a publisher key: every
/// loader call in the daemon's crates that names one is a listed
/// command-line-only caller.
#[test]
fn the_daemon_never_loads_the_operator_key_or_a_publisher_key() {
    let root = workspace_root();
    let mut unlisted = Vec::new();
    let mut listed_seen = Vec::new();
    for file in daemon_linked_source_files(&root) {
        let rel = relative(&root, &file);
        let text = std::fs::read_to_string(&file).unwrap();
        for (line, function) in operator_or_publisher_loads(&text) {
            let entry = (rel.as_str(), function.as_str());
            if OPERATOR_OR_PUBLISHER_KEY_CALLERS.contains(&entry) {
                listed_seen.push((rel.clone(), function));
            } else {
                unlisted.push(format!("{rel}:{line} in {function}"));
            }
        }
    }
    assert!(
        unlisted.is_empty(),
        "a daemon path loads an operator or publisher key: {unlisted:?}"
    );
    // Every listed caller still exists, so the list cannot drift into noise.
    for (file, function) in OPERATOR_OR_PUBLISHER_KEY_CALLERS {
        assert!(
            listed_seen.contains(&(file.to_owned(), function.to_owned())),
            "listed caller {function} in {file} no longer loads an operator or publisher key; remove it from the list"
        );
    }
}

/// Planted positive control: a daemon-start function that loads the operator
/// key, and one that loads a publisher key, are found and are not listed; so
/// is a loader call that is only listed when its function is.
#[test]
fn the_daemon_key_guard_finds_a_planted_loader() {
    let operator = "fn start_daemon() {\n    let key = lillux::crypto::load_signing_key(&operator_key_path)?;\n}\n";
    let hits = operator_or_publisher_loads(operator);
    assert_eq!(hits, vec![(2, "start_daemon".to_owned())]);
    assert!(
        !OPERATOR_OR_PUBLISHER_KEY_CALLERS
            .iter()
            .any(|(_, function)| *function == "start_daemon")
    );
    let publisher =
        "pub fn open_publisher() {\n    let k = NodeIdentity::load_from_pinned_file(&file)?;\n}\n";
    assert_eq!(
        operator_or_publisher_loads(publisher),
        vec![(2, "open_publisher".to_owned())]
    );
    // The node key is not an operator or publisher key.
    let node = "fn load_node() {\n    let key = NodeIdentity::load(&node_path)?;\n}\n";
    assert!(operator_or_publisher_loads(node).is_empty());
    // A real source that holds the operator accessor is read by the same
    // scan: the scan sees the daemon's own test fixtures when they are not
    // excluded, which is why they are.
    let fixture = std::fs::read_to_string(
        workspace_root().join("crates/bin/daemon/src/test_support/fast_fixture.rs"),
    )
    .unwrap();
    assert!(fixture.contains("operator_signing_key_path"));
}

#[test]
fn the_descriptor_adoption_is_gated_to_test_builds_and_reads_no_environment() {
    let src = workspace_root().join("crates/kernel/lillux/src");
    let crypto = std::fs::read_to_string(src.join("crypto.rs")).unwrap();
    let gate = "#[cfg(any(test, feature = \"test-support\"))]\npub mod test_unlock;";
    assert!(crypto.contains(gate), "test_unlock must be cfg-gated");
    for empty in [
        "#[cfg(not(feature = \"test-support\"))]\npub fn adopt_test_unlock_at_start() {}",
        "#[cfg(not(feature = \"test-support\"))]\npub fn forward_test_unlock_to_command(_command: &mut std::process::Command) {}",
    ] {
        assert!(
            crypto.contains(empty),
            "a build without test-support must do nothing: {empty}"
        );
    }
    let key_file = std::fs::read_to_string(src.join("crypto/key_file.rs")).unwrap();
    let ensure_gate = "#[cfg(any(test, feature = \"test-support\"))]\npub fn ensure_process_random_supplied_secret";
    assert!(key_file.contains(ensure_gate));
    let getter =
        "#[cfg(any(test, feature = \"test-support\"))]\npub(super) fn installed_supplied_secret";
    assert!(
        key_file.contains(getter),
        "the only byte accessor is test-gated and module-private"
    );
    // The adoption code (everything before its test module) reads no
    // environment and names no environment slot.
    let unlock = std::fs::read_to_string(src.join("crypto/test_unlock.rs")).unwrap();
    let adoption = unlock.split("#[cfg(test)]\nmod tests").next().unwrap();
    for needle in [
        ["std::", "env"].concat(),
        ["env", "::var"].concat(),
        ["_from", "_env"].concat(),
        ["DESCRIPTOR", "_SLOT"].concat(),
    ] {
        assert!(!adoption.contains(&needle), "{needle}");
    }
}

#[test]
fn the_item_signing_unlock_seam_is_gated_to_test_builds() {
    let src = workspace_root().join("crates/kernel/lillux/src");
    let item = std::fs::read_to_string(src.join("item_signing.rs")).unwrap();
    let gate = "#[cfg(any(test, feature = \"test-support\"))]\npub fn item_signing_key_with_unlock";
    assert!(item.contains(gate), "the seam must be cfg-gated");
    // Outside Lillux, only the one core-tools loader names it, behind the same gate.
    let root = workspace_root();
    let mut files = Vec::new();
    files_with_extension(&root.join("crates"), ".rs", &mut files);
    let name = ["item_signing_key_with", "_unlock"].concat();
    let mut users = Vec::new();
    for file in files {
        let rel = relative(&root, &file);
        if rel.starts_with("crates/kernel/lillux/")
            || rel.ends_with("process_unlock_seams_guard.rs")
        {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        if text.contains(&name) {
            let at = text.find(&name).unwrap();
            let before = &text[..at];
            assert!(
                before
                    .trim_end()
                    .ends_with("if let Ok(key) = lillux::item_signing::")
                    && before.contains("#[cfg(any(test, feature = \"test-support\"))]"),
                "{rel} names the seam outside a test-support gate"
            );
            users.push(rel);
        }
    }
    assert_eq!(
        users,
        ["crates/tools/core-tools/src/actions/build_bundle.rs"]
    );
}

#[test]
fn no_crate_enables_lillux_test_support_in_its_normal_dependencies() {
    let root = workspace_root();
    let mut manifests = Vec::new();
    files_with_extension(&root.join("crates"), "Cargo.toml", &mut manifests);
    let mut offenders = Vec::new();
    for manifest in manifests {
        let text = std::fs::read_to_string(&manifest).unwrap();
        let mut normal = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') {
                normal = trimmed == "[dependencies]"
                    || trimmed == "[build-dependencies]"
                    || (trimmed.starts_with("[target.") && trimmed.ends_with(".dependencies]"));
                continue;
            }
            if normal
                && (trimmed.starts_with("lillux ") || trimmed.starts_with("lillux="))
                && trimmed.contains("test-support")
            {
                offenders.push(relative(&root, &manifest));
            }
        }
    }
    assert_eq!(offenders, Vec::<String>::new());
}
