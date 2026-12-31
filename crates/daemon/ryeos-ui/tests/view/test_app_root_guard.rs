//! A test build never resolves the platform's default app root
//! (`<data_dir>/ryeos`), the directory no test may touch: with the engine's
//! `test-support` feature, `ryeos_engine::roots::app_root()` consults a
//! once-per-process test root first and, with no `RYEOS_APP_ROOT`, pins a
//! fresh temporary root instead of falling back to the default.

#[test]
fn a_test_build_never_resolves_the_platform_default_app_root() {
    let first = ryeos_engine::roots::app_root().expect("a test build resolves an app root");
    if let Some(default) = ryeos_engine::roots::platform_default_app_root() {
        assert_ne!(
            first, default,
            "a test resolved the platform default app root"
        );
    }
    if std::env::var_os("RYEOS_APP_ROOT").is_none() {
        assert!(
            first.starts_with(std::env::temp_dir()),
            "with no RYEOS_APP_ROOT the test root is a temporary directory: {}",
            first.display()
        );
        assert_eq!(
            ryeos_engine::roots::test_app_root::pinned(),
            Some(first.as_path()),
            "the root is pinned for the process"
        );
    }
    assert_eq!(
        ryeos_engine::roots::app_root().unwrap(),
        first,
        "the process keeps one app root"
    );
}

/// An inherited `RYEOS_APP_ROOT` is honoured by a test build only inside the
/// temporary directory; any other path (a real node's root a developer's
/// shell exports) is refused with the variable named, and `app_root()`
/// panics with that refusal. The decision is checked here without writing the
/// environment, which would race the test binary's other threads.
#[test]
fn an_inherited_app_root_outside_the_temporary_directory_is_refused() {
    use ryeos_engine::roots::test_app_root::inherited_root_allowed;
    let temp = std::env::temp_dir();
    let inside = temp.join("ryeos-test-node");
    assert_eq!(inherited_root_allowed(&inside, &temp), Ok(inside.clone()));
    let mut outside = vec![std::path::PathBuf::from("/var/lib/ryeos-release-authority")];
    if let Some(default) = ryeos_engine::roots::platform_default_app_root() {
        outside.push(default);
    }
    for root in outside {
        let refusal = inherited_root_allowed(&root, &temp)
            .expect_err("a root outside the temporary directory is refused");
        assert!(
            refusal.contains("RYEOS_APP_ROOT") && refusal.contains(&root.display().to_string()),
            "the refusal names the variable and the path: {refusal}"
        );
    }
}

/// A root that leaves the temporary directory through `..`, or through a
/// symlink inside it that points elsewhere, is refused: the check compares
/// canonical paths (through the nearest existing ancestor for a root that
/// does not exist yet) and rejects any `..` component.
#[test]
fn a_root_that_escapes_the_temporary_directory_is_refused() {
    use ryeos_engine::roots::test_app_root::inherited_root_allowed;
    let temp = std::env::temp_dir();
    let escape = temp.join("..").join("var").join("lib").join("ryeos-node");
    assert!(
        inherited_root_allowed(&escape, &temp).is_err(),
        "a `..` escape is refused"
    );

    let outside =
        tempfile::tempdir_in(std::env::current_dir().expect("the test's working directory"))
            .expect("a directory outside the temporary directory");
    let links = tempfile::tempdir().expect("a directory inside the temporary directory");
    let link = links.path().join("node");
    lillux::tree_entry::create_tree_symlink(outside.path(), &link).expect("plant the symlink");
    if !outside.path().starts_with(&temp) {
        assert!(
            inherited_root_allowed(&link, &temp).is_err(),
            "a symlink inside the temporary directory that leads out of it is refused"
        );
        assert!(
            inherited_root_allowed(&link.join("not-yet"), &temp).is_err(),
            "a root below such a symlink that does not exist yet is refused"
        );
    }
}
