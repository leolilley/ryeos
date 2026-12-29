//! A node's sync table can shrink (a bundle is uninstalled) between a sender
//! reading it and the push arriving. Admission judges a path against the table
//! as it stands then and names the path it refuses.

use super::*;
use std::collections::HashMap;

fn manifest(paths: &[&str]) -> SourceManifest {
    SourceManifest {
        item_source_hashes: paths
            .iter()
            .map(|p| ((*p).to_string(), "ab".repeat(32)))
            .collect::<HashMap<_, _>>(),
    }
}

fn table(roots: &[&str]) -> SyncInclude {
    SyncInclude::new(
        roots
            .iter()
            .map(|r| SyncIncludeEntry::directory(*r))
            .collect(),
    )
    .expect("valid table")
}

const PATH: &str = ".ryeos/views/home.yaml";

fn admit(m: &SourceManifest, include: &SyncInclude) -> Result<()> {
    validate_project_manifest_paths(m, ProjectSyncScope::AiOnly, None, include)
}

#[test]
fn a_root_the_table_no_longer_has_is_refused_with_the_typed_code_naming_the_path() {
    let m = manifest(&[PATH]);
    admit(&m, &table(&[".ryeos/views", ".ryeos/tools"])).expect("the root is in the table");

    let error = admit(&m, &table(&[".ryeos/tools"])).unwrap_err();
    let outside = error
        .downcast_ref::<ProjectPathOutsideSyncTable>()
        .unwrap_or_else(|| panic!("not the typed refusal: {error:#}"));
    assert_eq!(outside.path, PATH);
    assert!(
        format!("{error:#}").starts_with(ProjectPathOutsideSyncTable::CODE),
        "the message leads with the code: {error:#}"
    );
}

#[test]
fn a_path_outside_every_root_is_refused_even_by_a_table_with_other_roots() {
    let error = admit(
        &manifest(&[".ryeos/surfaces/a.yaml"]),
        &table(&[".ryeos/views"]),
    )
    .unwrap_err();
    assert!(
        error
            .downcast_ref::<ProjectPathOutsideSyncTable>()
            .is_some()
    );
}

#[test]
fn a_stored_path_is_judged_without_the_table() {
    // A head already admitted stays readable after its root leaves the table:
    // the stored check passes no table at all.
    validate_project_manifest_path_inner(PATH, ProjectSyncScope::AiOnly, None, None)
        .expect("a stored path does not need its root in the table");
}

#[test]
fn node_owned_state_is_refused_whatever_the_table_says() {
    // A table cannot name a protected root, so shrinking or growing it never
    // admits node-owned state.
    assert!(SyncInclude::new(vec![SyncIncludeEntry::directory(".ryeos/state")]).is_err());
    let error = admit(
        &manifest(&[".ryeos/state/bundle-state/central-auth/session.json"]),
        &SyncInclude::for_tests(),
    )
    .unwrap_err();
    assert!(
        error
            .downcast_ref::<ProjectPathOutsideSyncTable>()
            .is_none(),
        "node-owned state is refused as protected, not as a missing root: {error:#}"
    );
}
