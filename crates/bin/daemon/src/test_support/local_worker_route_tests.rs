use std::path::{Path, PathBuf};

use super::{PROVIDER_ID, PROVIDER_ID_B};

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("ryeosd lives below the repository root")
        .to_path_buf()
}

fn files_under(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files_under(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// The planted routes are contract fixtures: no shipped init profile and no
/// shipped command item (the first-run path) names either provider id. The
/// ids are this module's own constants, so no list of names is kept here.
#[test]
fn the_fixture_routes_are_named_by_no_shipped_profile_or_command_item() {
    let bundles = repository().join("bundles");
    let mut files = Vec::new();
    files_under(&bundles.join(".ryeos/node/init"), &mut files);
    for bundle in std::fs::read_dir(&bundles).expect("read bundles").flatten() {
        files_under(&bundle.path().join(".ryeos/node/commands"), &mut files);
    }
    assert!(
        files.len() > 10,
        "the scan found the shipped profiles and command items: {}",
        files.len()
    );
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        for id in [PROVIDER_ID, PROVIDER_ID_B] {
            assert!(
                !text.contains(id),
                "{} names the contract fixture route {id}",
                file.display()
            );
        }
    }
}
