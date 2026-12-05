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
    // test-only descriptor adoption, and the person-key password prompt. The
    // node unlock holder and the platform-held source are the only other
    // sources that may be added here.
    assert_eq!(
        installing,
        [
            "crates/clients/transport/src/wallet/prompt.rs",
            "crates/kernel/lillux/src/crypto/key_file.rs",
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
