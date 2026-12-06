//! Source guards for the process unlock and its test-only hand-off.
//!
//! - Only the named unlock sources may install the process unlock; today the
//!   production caller set is empty. The test-support installers are named.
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
    // platform unlock source's two named installers (the secret a platform's
    // secret store provides, and the password a person types at the prompt),
    // and the test-only descriptor adoption. The node unlock holder and the
    // agent are the only further sources that may be added here.
    assert_eq!(
        installing,
        [
            "crates/kernel/lillux/src/crypto/key_file.rs",
            "crates/kernel/lillux/src/crypto/platform_unlock.rs",
            "crates/kernel/lillux/src/crypto/test_unlock.rs",
        ]
    );
    // The random test installer is Lillux-internal and test-only.
    for path in &ensuring {
        assert!(path.starts_with("crates/kernel/lillux/src/"), "{path}");
    }
}

/// The named installers of the platform unlock source are called from exactly
/// the places that hold such a source: the CLI's non-interactive init and
/// start, the daemon's start, and the interactive onboarding prompt.
#[test]
fn only_pinned_sites_call_the_named_unlock_installers() {
    let root = workspace_root();
    let mut files = Vec::new();
    files_with_extension(&root.join("crates"), ".rs", &mut files);
    let platform = ["install_platform_held", "_unlock("].concat();
    let prompted = ["install_prompted_password", "_unlock("].concat();
    let mut platform_callers = Vec::new();
    let mut prompted_callers = Vec::new();
    for file in files {
        let rel = relative(&root, &file);
        if rel == "crates/kernel/lillux/tests/process_unlock_seams_guard.rs"
            || rel == "crates/kernel/lillux/src/crypto/platform_unlock.rs"
        {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        if text.contains(&platform) {
            platform_callers.push(rel.clone());
        }
        if text.contains(&prompted) {
            prompted_callers.push(rel);
        }
    }
    platform_callers.sort();
    prompted_callers.sort();
    assert_eq!(
        platform_callers,
        ["crates/daemon/ryeos-node/src/platform_unlock.rs"]
    );
    assert_eq!(
        prompted_callers,
        ["crates/bin/cli/src/tty/onboarding_flow.rs"]
    );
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
