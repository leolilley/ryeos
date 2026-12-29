//! Each content-tier field, planted at a small figure, admits a capture at
//! the figure and refuses one over it with the typed refusal naming the field.

use super::*;
use crate::external_content::{
    DigestOnlyExternalContentSink, ExternalCapturePolicy, LaunchCaptureBudget, capture_tree,
};

fn tree(files: &[(&str, usize)]) -> (tempfile::TempDir, lillux::PinnedDirectory) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("out");
    std::fs::create_dir_all(&root).unwrap();
    for (name, size) in files {
        std::fs::write(root.join(name), vec![b'x'; *size]).unwrap();
    }
    let pinned = lillux::PinnedDirectory::open(&root).unwrap().unwrap();
    (temp, pinned)
}

fn capture(
    files: &[(&str, usize)],
    budget: LaunchCaptureBudget,
) -> anyhow::Result<ExternalContentManifestObject> {
    let (_temp, root) = tree(files);
    let ignore = crate::ignore::IgnoreMatcher::from_config(&crate::ignore::IgnoreConfig {
        patterns: vec![],
    })
    .unwrap();
    let policy = ExternalCapturePolicy::new("out".to_owned(), &ignore).unwrap();
    let mut budget = budget;
    capture_tree(
        &root,
        &[],
        &policy,
        &mut budget,
        &mut DigestOnlyExternalContentSink,
    )
}

fn tier(entries: usize, file: u64, total: u64) -> anyhow::Result<LaunchCaptureBudget> {
    Ok(
        LaunchCaptureBudget::bounded(8, entries, file, total)?.naming_bound_fields(
            Some(CONTENT_TIER_MAX_FILE_BYTES_FIELD),
            Some(CONTENT_TIER_MAX_TOTAL_BYTES_FIELD),
        ),
    )
}

fn refusal(error: &anyhow::Error) -> ContentTierBoundExceeded {
    ContentTierBoundExceeded::in_chain(error)
        .unwrap_or_else(|| panic!("not a content-tier refusal: {error:#}"))
        .clone()
}

#[test]
fn max_entries_admits_at_the_figure_and_refuses_one_over() {
    let files = [("a", 1), ("b", 1), ("c", 1)];
    capture(&files[..2], tier(2, 64, 64).unwrap()).unwrap();
    let error = capture(&files, tier(2, 64, 64).unwrap()).unwrap_err();
    // The entry figure keeps its caller refusal code.
    assert_eq!(
        crate::caller_refusal::CallerRefusal::in_chain(&error).map(|refusal| refusal.code),
        Some(crate::caller_refusal::EXTERNAL_CONTENT_ENTRY_LIMIT_EXCEEDED.code),
        "{error:#}"
    );
}

#[test]
fn max_file_bytes_admits_at_the_figure_and_refuses_one_over() {
    capture(&[("a", 16)], tier(4, 16, 64).unwrap()).unwrap();
    let error = capture(&[("a", 17)], tier(4, 16, 64).unwrap()).unwrap_err();
    assert_eq!(
        refusal(&error),
        ContentTierBoundExceeded {
            field: CONTENT_TIER_MAX_FILE_BYTES_FIELD,
            observed: 17,
            bound: 16,
        }
    );
}

#[test]
fn max_total_bytes_admits_at_the_figure_and_refuses_one_over() {
    capture(&[("a", 10), ("b", 10)], tier(4, 16, 20).unwrap()).unwrap();
    let error = capture(&[("a", 10), ("b", 11)], tier(4, 16, 20).unwrap()).unwrap_err();
    assert_eq!(
        refusal(&error),
        ContentTierBoundExceeded {
            field: CONTENT_TIER_MAX_TOTAL_BYTES_FIELD,
            observed: 21,
            bound: 20,
        }
    );
}

#[test]
fn max_manifest_bytes_admits_at_the_figure_and_refuses_one_over() {
    let files = [("a", 1), ("b", 1)];
    let manifest = capture(&files, LaunchCaptureBudget::at_format_ceilings()).unwrap();
    // The same bytes the CAS stores and the old constant measured.
    let length = lillux::canonical_json(&serde_json::to_value(&manifest).unwrap())
        .unwrap()
        .len() as u64;
    let at = tier(4, 16, 64).unwrap().bounding_manifest(length);
    assert_eq!(capture(&files, at).unwrap(), manifest);
    let over = tier(4, 16, 64).unwrap().bounding_manifest(length - 1);
    let error = capture(&files, over).unwrap_err();
    assert_eq!(
        refusal(&error),
        ContentTierBoundExceeded {
            field: CONTENT_TIER_MAX_MANIFEST_BYTES_FIELD,
            observed: length,
            bound: length - 1,
        }
    );
}

#[test]
fn a_figure_of_zero_admits_nothing() {
    assert!(tier(0, 16, 64).is_err(), "zero entries");
    assert!(tier(4, 0, 64).is_err(), "zero file bytes");
    assert!(tier(4, 0, 0).is_err(), "zero total bytes");
    // No manifest is empty bytes, so a zero manifest figure refuses even an
    // empty tree.
    let error = capture(&[], tier(4, 16, 64).unwrap().bounding_manifest(0)).unwrap_err();
    let refused = refusal(&error);
    assert_eq!(refused.field, CONTENT_TIER_MAX_MANIFEST_BYTES_FIELD);
    assert_eq!(refused.bound, 0);
}

#[test]
fn a_single_file_capture_is_held_to_the_manifest_figure() {
    let (temp, _root) = tree(&[("one", 4)]);
    let parent = lillux::PinnedDirectory::open(&temp.path().join("out"))
        .unwrap()
        .unwrap();
    let mut budget = tier(4, 16, 64).unwrap().bounding_manifest(16);
    let error = crate::external_content::capture_file_at(
        &parent,
        std::ffi::OsStr::new("one"),
        "out/one",
        &mut budget,
        &mut DigestOnlyExternalContentSink,
    )
    .unwrap_err();
    assert_eq!(refusal(&error).field, CONTENT_TIER_MAX_MANIFEST_BYTES_FIELD);
}

#[test]
fn a_budget_without_a_tier_figure_keeps_the_format_ceiling() {
    assert_eq!(
        LaunchCaptureBudget::at_format_ceilings().max_manifest_bytes(),
        crate::external_content::MAX_CAPTURE_MANIFEST_BYTES
    );
    assert_eq!(
        LaunchCaptureBudget::bounded(8, 4, 16, 64)
            .unwrap()
            .max_manifest_bytes(),
        crate::external_content::MAX_CAPTURE_MANIFEST_BYTES
    );
}
