use super::*;

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap()
        .to_path_buf()
}

fn settings(profile: &str) -> InitSettings {
    InitSettings {
        profile: profile.to_owned(),
        bundle_source: BundleSourceRule::BesideBinary("share/ryeos".into()),
    }
}

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|word| (*word).to_owned()).collect()
}

/// `init`'s arguments for `tail` on a machine with no node, the item's rule
/// finding the repository's bundle tree.
fn first_run_argv(tail: &[&str], profile: &str) -> Vec<String> {
    let source = workspace().join("bundles");
    let trust = workspace().join("bundles/.ryeos/PUBLISHER_TRUST.toml");
    let mut tail = words(tail);
    tail.extend(["--trust-file".to_owned(), trust.display().to_string()]);
    init_argv(&tail, &settings(profile), &source, true, &|_| false).unwrap()
}

fn value_of(argv: &[String], flag: &str) -> Option<String> {
    let at = argv.iter().position(|word| word == flag)?;
    argv.get(at + 1).cloned()
}

#[test]
fn the_profile_a_first_run_takes_changes_with_the_item() {
    let standard = first_run_argv(&["--app-root", "/nonexistent-app"], "standard");
    assert_eq!(
        value_of(&standard, "--node-profile").as_deref(),
        Some("standard")
    );
    assert_eq!(
        value_of(&standard, "--host-class").as_deref(),
        Some("local")
    );
    let hosted = first_run_argv(&["--app-root", "/nonexistent-app"], "hosted-node");
    assert_eq!(
        value_of(&hosted, "--node-profile").as_deref(),
        Some("hosted-node")
    );
    assert_eq!(value_of(&hosted, "--host-class").as_deref(), Some("hosted"));
    let source = workspace().join("bundles").display().to_string();
    assert_eq!(value_of(&standard, "--source"), Some(source));
}

#[test]
fn flags_the_command_names_win_over_the_item_and_the_profile() {
    let named = first_run_argv(
        &["--node-profile", "core", "--host-class", "hosted"],
        "standard",
    );
    assert_eq!(value_of(&named, "--node-profile").as_deref(), Some("core"));
    assert_eq!(value_of(&named, "--host-class").as_deref(), Some("hosted"));
    assert_eq!(named.iter().filter(|w| *w == "--node-profile").count(), 1);
    let class_only = first_run_argv(&["--host-class", "local_unconfined"], "standard");
    assert_eq!(
        value_of(&class_only, "--host-class").as_deref(),
        Some("local_unconfined")
    );
    assert_eq!(
        class_only.iter().filter(|w| *w == "--host-class").count(),
        1
    );
    // A named tree is the one the profile's host class is read from, so
    // name the class too.
    let source = first_run_argv(
        &["--source", "/elsewhere", "--host-class", "local"],
        "standard",
    );
    assert_eq!(source.iter().filter(|w| *w == "--source").count(), 1);
    assert_eq!(value_of(&source, "--source").as_deref(), Some("/elsewhere"));
}

#[test]
fn with_a_node_the_item_adds_no_profile() {
    let source = workspace().join("bundles");
    let argv = init_argv(&[], &settings("standard"), &source, true, &|_| true).unwrap();
    assert!(
        !argv.iter().any(|word| word == "--node-profile"),
        "{argv:?}"
    );
    assert!(!argv.iter().any(|word| word == "--host-class"), "{argv:?}");
}

#[test]
fn a_tree_the_rule_finds_absent_is_not_named() {
    let argv = init_argv(
        &[],
        &settings("standard"),
        Path::new("/nonexistent-tree"),
        true,
        &|_| true,
    )
    .unwrap();
    assert!(!argv.iter().any(|word| word == "--source"), "{argv:?}");
}

#[test]
fn the_stop_wait_comes_from_the_item_unless_the_command_names_one() {
    let item = StopSettings { timeout_secs: 25 };
    assert_eq!(stop_argv(&[], &item), words(&["--timeout-secs", "25"]));
    assert_eq!(
        stop_argv(&words(&["--timeout-secs=5"]), &item),
        words(&["--timeout-secs=5"])
    );
}

#[test]
fn with_and_without_a_host_service_only_the_class_differs() {
    let source = workspace().join("bundles");
    let trust = workspace().join("bundles/.ryeos/PUBLISHER_TRUST.toml");
    let tail = words(&["--trust-file", &trust.display().to_string()]);
    let supervised = init_argv(&tail, &settings("standard"), &source, true, &|_| false).unwrap();
    let container = init_argv(&tail, &settings("standard"), &source, false, &|_| false).unwrap();
    assert_eq!(
        value_of(&supervised, "--node-profile"),
        value_of(&container, "--node-profile")
    );
    assert_eq!(
        value_of(&supervised, "--host-class").as_deref(),
        Some("local")
    );
    assert_eq!(
        value_of(&container, "--host-class").as_deref(),
        Some("hosted")
    );
    let differing: Vec<_> = supervised
        .iter()
        .zip(&container)
        .filter(|(a, b)| a != b)
        .collect();
    assert_eq!(differing.len(), 1, "{supervised:?} / {container:?}");
    // A profile that states one class gives it either way.
    for has_host_service in [true, false] {
        let argv = init_argv(
            &tail,
            &settings("release-authority"),
            &source,
            has_host_service,
            &|_| false,
        )
        .unwrap();
        assert_eq!(value_of(&argv, "--host-class").as_deref(), Some("local"));
    }
}
