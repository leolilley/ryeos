//! Guard: the installed daemon image never loads or removes an AppArmor profile.
//!
//! Once a daemon image's user namespace profile is loaded, the profile confines
//! the image's own administrator run, and the kernel refuses a confined process
//! policy administration. Loading and removing the profile belong to the
//! unconfined CLI's administrator step, so nothing the daemon image runs may
//! reach the parser, the profile loader, or the functions that call them.

use std::path::{Path, PathBuf};

const PROFILE_CALLS: &[&str] = &[
    "apparmor_parser",
    "root_profile_loader",
    "install_userns_profile",
    "remove_userns_profile",
    "with_userns_profile",
    "remove_unassociated_userns_profiles",
    "install_host_service_profile",
    "settle_host_service_profiles",
    "host_profile::",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("workspace root")
        .to_path_buf()
}

fn rust_files(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory)
        .expect("read directory")
        .flatten()
    {
        let path = entry.path();
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn the_daemon_image_makes_no_profile_call() {
    let mut files = Vec::new();
    rust_files(&workspace_root().join("crates/bin/daemon/src"), &mut files);
    let mut offenders = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("read source");
        for call in PROFILE_CALLS {
            if text.contains(call) {
                offenders.push(format!("{} names {call}", file.display()));
            }
        }
    }
    assert!(offenders.is_empty(), "{offenders:#?}");
}

#[test]
fn only_the_cli_step_calls_the_node_profile_functions() {
    let mut files = Vec::new();
    rust_files(
        &workspace_root().join("crates/daemon/ryeos-node/src"),
        &mut files,
    );
    let mut offenders = Vec::new();
    for file in files {
        if file
            .file_name()
            .is_some_and(|name| name == "host_profile.rs")
        {
            continue;
        }
        let text = std::fs::read_to_string(&file).expect("read source");
        for call in [
            "install_host_service_profile",
            "settle_host_service_profiles",
            "root_profile_loader",
        ] {
            if text.contains(call) {
                offenders.push(format!("{} names {call}", file.display()));
            }
        }
    }
    assert!(offenders.is_empty(), "{offenders:#?}");
}

#[test]
fn provisioning_and_retiring_a_service_do_not_touch_a_profile() {
    let text = std::fs::read_to_string(
        workspace_root().join("crates/kernel/lillux/src/host_service/mod.rs"),
    )
    .expect("read host service module");
    for (from, to) in [
        (
            "pub fn provision_host_service(",
            "pub fn install_host_service_profile(",
        ),
        ("pub fn retire_host_service(", "pub use installation::"),
    ] {
        let start = text.find(from).expect("function present");
        let end = start + text[start..].find(to).expect("function ends");
        let body = &text[start..end];
        for call in PROFILE_CALLS {
            assert!(!body.contains(call), "{from} names {call}");
        }
    }
}
