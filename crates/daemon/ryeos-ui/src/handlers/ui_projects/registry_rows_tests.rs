//! Rows of the project registry name a registered checkout: the key survives
//! a move, a row no registration holds is not listed, and records of the
//! earlier id are deleted at load.

use super::*;
use crate::test_support::{add_fixture_project, build_test_state};
use ryeos_app::principal::{LOCAL_PRINCIPAL_ID, PrincipalStore};

async fn operator_store(state: &AppState) -> ryeos_app::principal::LockedPrincipalStore {
    PrincipalStore::locked_principal(&state.config.app_root, LOCAL_PRINCIPAL_ID)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_row_keeps_its_key_when_the_registered_folder_moves() {
    let (_tmp, _store, state) = build_test_state();
    let from = tempfile::tempdir().unwrap();
    let to = tempfile::tempdir().unwrap();
    let key = add_fixture_project(&state, from.path()).await;
    assert!(
        key.starts_with("pid:v1:")
            && ryeos_client_base::surface::view_sets::valid_project_key(&key),
        "{key}"
    );
    let store = operator_store(&state).await;
    let listed = load_projects(&store, &state).unwrap().projects;
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0].root,
        from.path().canonicalize().unwrap().display().to_string()
    );

    let registrations = registry_rows::registrations(&state).unwrap();
    let identity = registrations[0].registration.identity.clone();
    ryeos_node::project_registry::move_checkout(&ryeos_node::project_registry::RegistrationMove {
        app_root: &state.config.app_root,
        node: &state.identity,
        request_digest: &"1".repeat(64),
        from: &from.path().canonicalize().unwrap(),
        to: &to.path().canonicalize().unwrap(),
        identity: &identity,
    })
    .unwrap();

    let moved = load_projects(&store, &state).unwrap().projects;
    assert_eq!(moved.len(), 1);
    assert_eq!(moved[0].project_key, key);
    assert_eq!(
        moved[0].root,
        to.path().canonicalize().unwrap().display().to_string()
    );
}

#[tokio::test]
async fn a_row_no_registration_holds_is_not_listed_and_a_folder_must_be_registered_to_be_added() {
    let (_tmp, _store, state) = build_test_state();
    let folder = tempfile::tempdir().unwrap();
    let store = operator_store(&state).await;
    let mut file = ProjectsFile::default();
    file.projects.push(ProjectEntry {
        project_key: "pid:v1:nobody/gone/0123456789abcdef0123456789abcdef".into(),
        name: "gone".into(),
        root: String::new(),
        added_at: "2026-12-01T00:00:00Z".into(),
        tags: Vec::new(),
    });
    store
        .write_yaml(&store.paths().projects_config(), &file)
        .unwrap();
    assert!(load_projects(&store, &state).unwrap().projects.is_empty());

    let refused =
        registry_rows::key_for_registered_checkout(&state, &folder.path().canonicalize().unwrap())
            .expect_err("an unregistered folder is refused");
    assert!(
        format!("{refused:?}").contains("project_not_registered"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn records_keyed_by_the_earlier_local_id_are_deleted_at_load() {
    let (_tmp, _store, state) = build_test_state();
    let store = operator_store(&state).await;
    let projects_path = store.paths().projects_config();
    std::fs::create_dir_all(projects_path.parent().unwrap()).unwrap();
    std::fs::write(
        projects_path,
        "version: 1\nprojects:\n  - local_id: prj_old\n    name: old\n    root: /srv/old\n    added_at: \"2026-11-01T00:00:00Z\"\n    tags: []\n",
    )
    .unwrap();
    assert!(load_projects(&store, &state).unwrap().projects.is_empty());

    let mut config = serde_yaml::to_value(RyeosConfigFile::default()).unwrap();
    config["version"] = serde_yaml::Value::from(RYEOS_UI_CONFIG_VERSION - 1);
    config["particular_view_sets"] =
        serde_yaml::from_str("[{id: vs_old, context: {project: {local_id: prj_old}}}]").unwrap();
    let loaded = keyed_by_project_key(config).unwrap();
    assert_eq!(loaded.version, RYEOS_UI_CONFIG_VERSION);
    assert!(loaded.particular_view_sets.is_empty());
    assert!(!serde_yaml::to_string(&loaded).unwrap().contains("local_id"));
}

fn saved_surface(id: &str, project: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "id": id, "title": id,
        "origin": {"surface_ref": "surface:test/origin", "project": project},
        "view_sets": [{"id": "one", "name": "One", "relationships": [],
            "composition": {"schema": 2, "id": "one", "title": "One", "root": null}}],
        "tab_origins": {"one": {"surface_ref": "surface:test/tab", "project": project}},
        "active_view_set_id": "one"
    })
}

#[tokio::test]
async fn a_saved_surface_names_the_same_checkout_after_its_folder_moves() {
    let (_tmp, _store, state) = build_test_state();
    let from = tempfile::tempdir().unwrap();
    let to = tempfile::tempdir().unwrap();
    let key = add_fixture_project(&state, from.path()).await;
    let store = operator_store(&state).await;
    let mut config = RyeosConfigFile::default();
    config.reusable_surfaces.push(
        serde_json::from_value(saved_surface(
            "kept",
            serde_json::json!({"project_key": key}),
        ))
        .unwrap(),
    );
    store
        .write_yaml(&store.paths().ryeos_config(), &config)
        .unwrap();

    let registrations = registry_rows::registrations(&state).unwrap();
    let identity = registrations[0].registration.identity.clone();
    ryeos_node::project_registry::move_checkout(&ryeos_node::project_registry::RegistrationMove {
        app_root: &state.config.app_root,
        node: &state.identity,
        request_digest: &"2".repeat(64),
        from: &from.path().canonicalize().unwrap(),
        to: &to.path().canonicalize().unwrap(),
        identity: &identity,
    })
    .unwrap();

    let loaded = store.load_ui_config().unwrap();
    assert_eq!(loaded.reusable_surfaces.len(), 1);
    let record = &loaded.reusable_surfaces[0];
    assert_eq!(record.origin.project.as_ref().unwrap().project_key, key);
    assert_eq!(
        record.tab_origins["one"]
            .project
            .as_ref()
            .unwrap()
            .project_key,
        key
    );
    let root = registry_rows::root_of(&registry_rows::registrations(&state).unwrap(), &key);
    assert_eq!(
        root,
        Some(to.path().canonicalize().unwrap().display().to_string())
    );
}

#[tokio::test]
async fn a_saved_surface_keyed_by_the_earlier_local_id_is_deleted_at_load_and_the_rest_is_kept() {
    let mut config = serde_yaml::to_value(RyeosConfigFile::default()).unwrap();
    config["version"] = serde_yaml::Value::from(RYEOS_UI_CONFIG_VERSION - 1);
    let old = saved_surface("old", serde_json::json!({"local_id": "prj_old"}));
    let mut tab_only = saved_surface("tab_only", serde_json::Value::Null);
    tab_only["origin"] = serde_json::json!({"surface_ref": "surface:test/origin"});
    tab_only["tab_origins"]["one"]["project"] = serde_json::json!({"local_id": "prj_old"});
    let plain = saved_surface("plain", serde_json::Value::Null);
    config["reusable_surfaces"] = serde_yaml::to_value(vec![old, tab_only, plain]).unwrap();
    let loaded = keyed_by_project_key(config).unwrap();
    assert_eq!(loaded.version, RYEOS_UI_CONFIG_VERSION);
    let ids: Vec<&str> = loaded
        .reusable_surfaces
        .iter()
        .map(|record| record.id.as_str())
        .collect();
    assert_eq!(ids, ["plain"]);
}

/// A stored file reads as unwritten only when it does not exist; an empty,
/// `null`, versionless or broken file is refused with its name.
fn check_loader<T: std::fmt::Debug>(
    path: &std::path::Path,
    file_name: &str,
    load: impl Fn() -> anyhow::Result<T>,
) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let _ = std::fs::remove_file(path);
    load()
        .unwrap_or_else(|error| panic!("{file_name} missing must read as the default: {error:#}"));
    for (case, body) in [
        ("empty", ""),
        ("null", "null\n"),
        ("tilde", "~\n"),
        ("no version", "something: else\n"),
        ("broken", "version: [unclosed\n"),
    ] {
        std::fs::write(path, body).unwrap();
        let error = load().expect_err(case);
        let text = format!("{error:#}");
        // A versionless mapping is refused by the version check, which
        // names the version; every other case names the file.
        let expected = if case == "no version" {
            "version"
        } else {
            file_name
        };
        assert!(
            text.contains(expected),
            "{case}: the refusal does not name `{expected}`: {text}"
        );
    }
}

#[tokio::test]
async fn each_loader_reads_only_an_absent_file_as_unwritten() {
    let (_tmp, _store, state) = build_test_state();
    let store = operator_store(&state).await;
    let paths = store.paths();
    check_loader(&paths.projects_config(), "projects.yaml", || {
        read_projects(&store)
    });
    check_loader(&paths.ryeos_recent(), "recent.yaml", || store.load_recent());
    check_loader(&paths.ryeos_config(), "ryeos-ui.yaml", || {
        store.load_ui_config()
    });
}
