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

/// The long flags `handler` parses, from its own argument parser.
fn parsed_flags(handler: &str) -> std::collections::BTreeSet<String> {
    use clap::CommandFactory;
    let command = match handler {
        "lifecycle_init" => crate::lifecycle_commands::init::InitArgs::command(),
        "lifecycle_node_host_setup" => {
            crate::lifecycle_commands::host_setup::NodeHostSetupArgs::command()
        }
        "lifecycle_start" => crate::lifecycle_commands::start::StartArgs::command(),
        "lifecycle_stop" => crate::lifecycle_commands::stop::StopArgs::command(),
        other => panic!("package handler {other} has no parser named in this test"),
    };
    command
        .get_arguments()
        .filter_map(|argument| argument.get_long())
        .map(|long| format!("--{long}"))
        .collect()
}

/// The shipped item whose dispatch names `handler`.
fn shipped_item_for(handler: &str) -> ryeos_runtime::CommandDef {
    let dir = workspace().join("bundles/core/.ryeos/node/commands");
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        let Ok(mut command) = serde_yaml::from_str::<ryeos_runtime::CommandDef>(&text) else {
            continue;
        };
        if matches!(&command.dispatch,
            ryeos_runtime::CommandDispatch::LocalHandler { handler: named, .. } if named == handler)
        {
            command.name = path.display().to_string();
            found.push(command);
        }
    }
    assert_eq!(found.len(), 1, "one shipped item names {handler}");
    found.remove(0)
}

#[test]
fn each_package_items_help_options_are_exactly_the_flags_its_handler_parses() {
    for handler in PACKAGE_HANDLERS {
        let item = shipped_item_for(handler.name);
        let listed = item
            .help
            .as_ref()
            .map(|help| {
                help.options
                    .iter()
                    .map(|option| option.flag.clone())
                    .collect::<std::collections::BTreeSet<_>>()
            })
            .unwrap_or_default();
        let parsed = parsed_flags(handler.name);
        let undocumented = parsed.difference(&listed).collect::<Vec<_>>();
        let not_taken = listed.difference(&parsed).collect::<Vec<_>>();
        assert!(
            undocumented.is_empty(),
            "{}: the handler {} parses {undocumented:?}, which the item's help.options leave out",
            item.name,
            handler.name
        );
        assert!(
            not_taken.is_empty(),
            "{}: the item's help.options list {not_taken:?}, which the handler {} does not parse",
            item.name,
            handler.name
        );
    }
}

#[test]
fn no_package_handler_parser_renders_help_of_its_own() {
    use clap::CommandFactory;
    for command in [
        crate::lifecycle_commands::init::InitArgs::command(),
        crate::lifecycle_commands::host_setup::NodeHostSetupArgs::command(),
        crate::lifecycle_commands::start::StartArgs::command(),
        crate::lifecycle_commands::stop::StopArgs::command(),
    ] {
        let error = command
            .clone()
            .try_get_matches_from(["--help"])
            .expect_err("--help is not a flag of the handler's parser");
        assert_ne!(
            error.kind(),
            clap::error::ErrorKind::DisplayHelp,
            "{} renders its own help",
            command.get_name()
        );
    }
}
