//! The shipped init profiles' `external_content.limits.max_entries`, where a
//! measurement set it below the profile's earlier value.
//!
//! The workflow-class profiles admitted 65536 entries, but a tree's manifest
//! is bounded to 8 MiB and a real node refused 65000 flat entries (8840137
//! bytes) while accepting 20000, about 136 bytes an entry. The profiles now
//! declare the most that bound can hold. The measurement record is
//! `state/ci-small-rows-X-23a-measurement.md` in the plan repository (runs
//! 50058303963 and 50070306703).

use std::path::Path;

const MEASURED_MAX_ENTRIES: u64 = 61_000;
const PROFILES: [&str; 3] = ["development", "contained-workflow", "hosted-workflow"];

fn max_entries(profile: &str) -> u64 {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/.ryeos/node/init/profiles")
        .join(format!("{profile}.yaml"));
    let text = lillux::signature::strip_signature_lines(
        &std::fs::read_to_string(&path).expect("read the shipped profile"),
    );
    let document: serde_yaml::Value = serde_yaml::from_str(&text).expect("parse the profile");
    document["policies"]["external_content"]["limits"]["max_entries"]
        .as_u64()
        .expect("the profile declares external_content max_entries")
}

#[test]
fn workflow_class_profiles_declare_the_measured_entry_count() {
    for profile in PROFILES {
        assert_eq!(
            max_entries(profile),
            MEASURED_MAX_ENTRIES,
            "{profile} external_content max_entries"
        );
    }
}

/// The local-inference runtime archive's deepest directory is eleven levels
/// below the root a hand import opens (its top directory and ten more, down to
/// `python/lib/python3.14/site-packages/<dist-info>/licenses/src/pip/_vendor/
/// cachecontrol`), measured on the pinned archive of 4481 entries.
#[cfg(unix)]
const RUNTIME_ARCHIVE_DIRECTORY_LEVELS: usize = 11;

#[cfg(unix)]
const RUNTIME_ARCHIVE_ENTRIES: usize = 4481;

#[cfg(unix)]
const IMPORT_ENTRY_MARGIN: usize = 10;

#[cfg(unix)]
fn local_inference_limit(key: &str) -> usize {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/.ryeos/node/init/profiles/local-inference.yaml");
    let text = lillux::signature::strip_signature_lines(
        &std::fs::read_to_string(&path).expect("read the shipped profile"),
    );
    let document: serde_yaml::Value = serde_yaml::from_str(&text).expect("parse the profile");
    document["policies"]["external_content"]["limits"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("the profile declares external_content {key}")) as usize
}

#[cfg(unix)]
fn capture_chain(levels: usize, max_depth: usize) -> anyhow::Result<()> {
    capture_planted(levels, 1, max_depth, 1000)
}

#[cfg(unix)]
fn capture_planted(
    levels: usize,
    files: usize,
    max_depth: usize,
    max_entries: usize,
) -> anyhow::Result<()> {
    let temporary = tempfile::tempdir().expect("temporary directory");
    let mut deepest = temporary.path().to_path_buf();
    for level in 0..levels {
        deepest.push(format!("d{level}"));
    }
    std::fs::create_dir_all(&deepest).unwrap();
    for file in 0..files {
        std::fs::write(deepest.join(format!("f{file}")), b"x").unwrap();
    }
    let root = lillux::PinnedDirectory::open(temporary.path())
        .unwrap()
        .expect("the planted root is a directory");
    let mut budget =
        ryeos_state::LaunchCaptureBudget::bounded(max_depth, max_entries, 1 << 20, 1 << 24)
            .unwrap();
    let mut sink = ryeos_state::DigestOnlyExternalContentSink;
    ryeos_state::capture_tree_exact(&root, &mut budget, &mut sink).map(|_| ())
}

#[cfg(unix)]
#[test]
fn local_inference_depth_admits_the_runtime_archive_and_refuses_one_level_more() {
    let max_depth = local_inference_limit("max_depth");
    capture_chain(RUNTIME_ARCHIVE_DIRECTORY_LEVELS, max_depth)
        .expect("a tree as deep as the runtime archive is admitted");
    let error = capture_chain(max_depth, max_depth)
        .expect_err("a directory at the declared depth is refused");
    assert_eq!(
        ryeos_state::caller_refusal::CallerRefusal::in_chain(&error),
        Some(&ryeos_state::caller_refusal::EXTERNAL_CONTENT_DEPTH_LIMIT_EXCEEDED),
        "got {error:#}"
    );
    assert!(
        max_depth > RUNTIME_ARCHIVE_DIRECTORY_LEVELS,
        "declared depth {max_depth} must exceed the archive's {RUNTIME_ARCHIVE_DIRECTORY_LEVELS} levels"
    );
}

#[cfg(unix)]
#[test]
fn local_inference_entry_limit_admits_the_runtime_archive_and_refuses_one_over() {
    let max_entries = local_inference_limit("max_entries");
    let max_depth = local_inference_limit("max_depth");
    assert!(
        max_entries >= RUNTIME_ARCHIVE_ENTRIES + IMPORT_ENTRY_MARGIN,
        "declared limit {max_entries} must hold the archive's {RUNTIME_ARCHIVE_ENTRIES} entries and the import's margin"
    );
    // One directory plus files: the entry count is the sum of both.
    capture_planted(1, RUNTIME_ARCHIVE_ENTRIES - 1, max_depth, max_entries)
        .expect("a tree with the archive's entry count is admitted");
    let error = capture_planted(1, max_entries, max_depth, max_entries)
        .expect_err("a tree one entry over the declared limit is refused");
    assert_eq!(
        ryeos_state::caller_refusal::CallerRefusal::in_chain(&error),
        Some(&ryeos_state::caller_refusal::EXTERNAL_CONTENT_ENTRY_LIMIT_EXCEEDED),
        "got {error:#}"
    );
}
