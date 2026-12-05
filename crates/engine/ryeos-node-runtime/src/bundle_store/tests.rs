use super::*;

fn tree(root: &Path) {
    std::fs::create_dir_all(root.join(".ai")).unwrap();
    std::fs::write(root.join(".ai/manifest.yaml"), "kind: bundle\n").unwrap();
}

/// Put a tree in the store under its true digest.
fn stored(app: &Path) -> (PathBuf, String) {
    let scratch = app.join("scratch");
    tree(&scratch);
    let digest = tree_digest(&scratch).unwrap();
    let folder = store_folder(app, &digest);
    std::fs::create_dir_all(store_root(app)).unwrap();
    std::fs::rename(&scratch, &folder).unwrap();
    (folder, digest)
}

#[test]
fn a_folder_named_by_its_own_digest_verifies() {
    let app = tempfile::tempdir().unwrap();
    let (folder, digest) = stored(app.path());
    assert_eq!(verify_registered_path(app.path(), &folder).unwrap(), digest);
}

#[test]
fn a_registered_path_outside_the_store_is_refused() {
    let app = tempfile::tempdir().unwrap();
    let (_, digest) = stored(app.path());
    for path in [
        app.path().join(".ryeos/bundles").join(&digest),
        app.path().join(".ryeos/bundle-store/nested").join(&digest),
        app.path()
            .join(".ryeos/bundle-store/../bundles")
            .join(&digest),
        PathBuf::from("/elsewhere").join(&digest),
        store_root(app.path()),
    ] {
        let refusal = digest_named_by(app.path(), &path).unwrap_err();
        assert_eq!(refusal.code, PATH_OUTSIDE_STORE, "{}", path.display());
    }
}

#[test]
fn a_final_component_that_is_not_a_digest_is_refused() {
    let app = tempfile::tempdir().unwrap();
    for name in ["core", "ABCDEF", &"a".repeat(63), &"g".repeat(64)] {
        let path = store_root(app.path()).join(name);
        assert_eq!(
            digest_named_by(app.path(), &path).unwrap_err().code,
            PATH_OUTSIDE_STORE
        );
    }
}

#[test]
fn a_folder_whose_bytes_changed_after_install_fails_its_digest() {
    let app = tempfile::tempdir().unwrap();
    let (folder, _) = stored(app.path());
    std::fs::write(folder.join(".ai/manifest.yaml"), "kind: changed\n").unwrap();
    assert_eq!(
        verify_registered_path(app.path(), &folder)
            .unwrap_err()
            .code,
        DIGEST_MISMATCH
    );
}

#[cfg(unix)]
#[test]
fn a_symlink_planted_as_the_store_folder_is_refused() {
    let app = tempfile::tempdir().unwrap();
    let (real, digest) = stored(app.path());
    let moved = app.path().join("moved");
    std::fs::rename(&real, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, store_folder(app.path(), &digest)).unwrap();
    assert_eq!(
        verify_registered_path(app.path(), &store_folder(app.path(), &digest))
            .unwrap_err()
            .code,
        PATH_OUTSIDE_STORE
    );
}

#[test]
fn the_inventory_lists_each_folder_with_the_names_that_hold_it() {
    let app = tempfile::tempdir().unwrap();
    let (held, held_digest) = stored(app.path());
    // A second folder no registration names, and install staging beside them.
    let loose = store_root(app.path()).join("b".repeat(64));
    std::fs::create_dir_all(&loose).unwrap();
    std::fs::create_dir_all(store_root(app.path()).join(".core.staging")).unwrap();
    let registrations = app.path().join(".ryeos/node/bundles");
    std::fs::create_dir_all(&registrations).unwrap();
    for name in ["alias", "core"] {
        std::fs::write(
            registrations.join(format!("{name}.yaml")),
            format!("kind: node\npath: {}\n", held.display()),
        )
        .unwrap();
    }

    let entries = inventory(app.path()).unwrap();
    assert_eq!(entries.len(), 2, "{entries:?}");
    let entry = entries.iter().find(|e| e.digest == held_digest).unwrap();
    assert_eq!(entry.registered_as, ["alias", "core"]);
    assert!(!entry.is_unreferenced());
    assert!(
        entries
            .iter()
            .any(|e| e.digest == "b".repeat(64) && e.is_unreferenced())
    );
}
