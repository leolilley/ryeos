//! The engine admits a profile's schema identities and the bridge loads them
//! from its own walk of the profile. Two lists kept by hand drift apart: a
//! field one names and the other forgets fails a launched worker. For every
//! shipped hosted profile these tests hold the two lists equal.

use super::*;

/// Every shipped hosted profile: the directory that holds it.
pub(super) fn shipped_profile_directories() -> Vec<std::path::PathBuf> {
    let bundles = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles")
        .canonicalize()
        .expect("the bundles directory");
    let mut directories = Vec::new();
    for bundle in std::fs::read_dir(&bundles).expect("bundles").flatten() {
        let workers = bundle.path().join(".ryeos/workers");
        let Ok(entries) = std::fs::read_dir(&workers) else {
            continue;
        };
        for worker in entries.flatten() {
            let hosted = worker.path().join("lib/hosted");
            if hosted.join("structured-session.profile.json").is_file() {
                directories.push(hosted);
            }
        }
    }
    directories.sort();
    directories
}

fn source_files(root: &std::path::Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &std::path::Path, dir: &std::path::Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).expect("source directory").flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, out);
            } else {
                let relative = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned();
                out.insert(relative, std::fs::read(&path).expect("source bytes"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn the_bridge_loads_exactly_the_schemas_the_engine_admits_for_every_shipped_profile() {
    let directories = shipped_profile_directories();
    assert!(
        directories.len() >= 3,
        "expected the codex, claude-code and opencode profiles, found {directories:?}"
    );
    for root in directories {
        let bytes = std::fs::read(root.join("structured-session.profile.json")).unwrap();
        let admitted =
            ryeos_engine::structured_session_profile::compile(&bytes, &source_files(&root))
                .unwrap_or_else(|error| {
                    panic!("{}: the engine refuses it: {error:#}", root.display())
                });
        let profile: StructuredSessionProfile = serde_json::from_slice(&bytes).unwrap();
        let loaded = load_profile_schemas(&root, &profile)
            .unwrap_or_else(|error| panic!("{}: the bridge refuses it: {error:#}", root.display()));
        let engine: std::collections::BTreeSet<_> =
            admitted.schema_hashes.keys().cloned().collect();
        let bridge: std::collections::BTreeSet<_> = loaded.keys().cloned().collect();
        assert_eq!(
            engine,
            bridge,
            "{}: the engine admits and the bridge loads different schemas",
            root.display()
        );
    }
}
