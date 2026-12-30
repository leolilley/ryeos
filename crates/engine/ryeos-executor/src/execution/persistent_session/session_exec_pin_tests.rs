use std::collections::HashMap;
use std::path::Path;

use anyhow::Result;
use ryeos_engine::contracts::PlanArgument;
use ryeos_state::objects::{
    ExternalContentKind, ExternalContentManifestEntryKind, ExternalContentMode,
    ExternalContentMountRoot, ExternalContentRealization, ExternalContentRealizationSet,
};

use super::session_exec_pin::{
    ManifestEntry, SESSION_EXEC_TARGET_DIGEST_MISMATCH_CODE, SESSION_EXEC_TARGET_UNPINNED_CODE,
    SessionExecTargetRefused, TARGET_DIGEST_VARIABLE, require_session_exec_target_pin,
};

const PROGRAM: &str = "/bundle/bin/ryeos-session-exec";
const TARGET: &str = "runtime/lib/loader";

fn tree(mount: &str, mode: ExternalContentMode) -> ExternalContentRealization {
    ExternalContentRealization {
        id: "runtime".to_owned(),
        kind: ExternalContentKind::Tree,
        mode,
        manifest_hash: "a".repeat(64),
        entry_count: 1,
        total_bytes: 1,
        mount_root: ExternalContentMountRoot::Project,
        mount: mount.to_owned(),
    }
}

fn set(entry: ExternalContentRealization) -> ExternalContentRealizationSet {
    ExternalContentRealizationSet::new(vec![entry]).unwrap()
}

fn digest(bytes: &[u8]) -> lillux::Sha256Digest {
    lillux::Sha256Digest::of(bytes)
}

fn holding(
    member: &'static str,
    bytes: &'static [u8],
) -> impl Fn(&ExternalContentRealization, &str) -> Result<Option<ManifestEntry>> {
    move |_, path| {
        Ok((path == member).then(|| {
            (
                ExternalContentManifestEntryKind::File,
                Some(digest(bytes).to_bare_hex()),
            )
        }))
    }
}

fn run(
    program: &str,
    target: &str,
    declared: Option<String>,
    realizations: &ExternalContentRealizationSet,
    lookup: impl Fn(&ExternalContentRealization, &str) -> Result<Option<ManifestEntry>>,
) -> Result<()> {
    let env: HashMap<String, String> = declared
        .into_iter()
        .map(|value| (TARGET_DIGEST_VARIABLE.to_owned(), value))
        .collect();
    require_session_exec_target_pin(
        Path::new(program),
        &[PlanArgument::literal(target)],
        &env,
        realizations,
        lookup,
    )
}

fn code(error: anyhow::Error) -> &'static str {
    error
        .downcast_ref::<SessionExecTargetRefused>()
        .unwrap()
        .code
}

#[test]
fn a_target_whose_signed_digest_matches_its_pinned_member_is_admitted() {
    let realized = set(tree("runtime", ExternalContentMode::Pinned));
    run(
        PROGRAM,
        TARGET,
        Some(digest(b"loader").to_string()),
        &realized,
        holding("lib/loader", b"loader"),
    )
    .unwrap();
}

#[test]
fn a_wrong_digest_is_refused_with_the_mismatch_code() {
    let realized = set(tree("runtime", ExternalContentMode::Pinned));
    let error = run(
        PROGRAM,
        TARGET,
        Some(digest(b"other").to_string()),
        &realized,
        holding("lib/loader", b"loader"),
    )
    .unwrap_err();
    assert_eq!(code(error), SESSION_EXEC_TARGET_DIGEST_MISMATCH_CODE);
}

#[test]
fn a_missing_or_untagged_digest_is_refused_as_unpinned() {
    let realized = set(tree("runtime", ExternalContentMode::Pinned));
    for declared in [None, Some(digest(b"loader").to_bare_hex())] {
        let error = run(
            PROGRAM,
            TARGET,
            declared,
            &realized,
            holding("lib/loader", b"loader"),
        )
        .unwrap_err();
        assert_eq!(code(error), SESSION_EXEC_TARGET_UNPINNED_CODE);
    }
}

#[test]
fn a_target_outside_a_pinned_tree_is_refused_as_unpinned() {
    let declared = Some(digest(b"loader").to_string());
    let pinned = set(tree("runtime", ExternalContentMode::Pinned));
    // Not a mount of any realization.
    let error = run(
        PROGRAM,
        "other/lib/loader",
        declared.clone(),
        &pinned,
        holding("lib/loader", b"loader"),
    )
    .unwrap_err();
    assert_eq!(code(error), SESSION_EXEC_TARGET_UNPINNED_CODE);
    // A bare name with no mount.
    let error = run(
        PROGRAM,
        "loader",
        declared.clone(),
        &pinned,
        holding("lib/loader", b"loader"),
    )
    .unwrap_err();
    assert_eq!(code(error), SESSION_EXEC_TARGET_UNPINNED_CODE);
    // A mount whose content is not pinned.
    let captured = set(tree("runtime", ExternalContentMode::Captured));
    let error = run(
        PROGRAM,
        TARGET,
        declared.clone(),
        &captured,
        holding("lib/loader", b"loader"),
    )
    .unwrap_err();
    assert_eq!(code(error), SESSION_EXEC_TARGET_UNPINNED_CODE);
    // A member the manifest does not hold, and a directory.
    let error = run(PROGRAM, TARGET, declared.clone(), &pinned, |_, _| Ok(None)).unwrap_err();
    assert_eq!(code(error), SESSION_EXEC_TARGET_UNPINNED_CODE);
    let error = run(PROGRAM, TARGET, declared, &pinned, |_, _| {
        Ok(Some((ExternalContentManifestEntryKind::Dir, None)))
    })
    .unwrap_err();
    assert_eq!(code(error), SESSION_EXEC_TARGET_UNPINNED_CODE);
}

#[test]
fn a_worker_that_does_not_run_session_exec_is_not_judged() {
    let realized = ExternalContentRealizationSet::default();
    run("/bundle/bin/other-tool", TARGET, None, &realized, |_, _| {
        Ok(None)
    })
    .unwrap();
}
