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

/// The argument parser of every package handler, by handler name.
fn handler_parser(handler: &str) -> clap::Command {
    use clap::CommandFactory;
    match handler {
        "lifecycle_init" => crate::lifecycle_commands::init::InitArgs::command(),
        "lifecycle_node_host_setup" => {
            crate::lifecycle_commands::host_setup::NodeHostSetupArgs::command()
        }
        "lifecycle_start" => crate::lifecycle_commands::start::StartArgs::command(),
        "lifecycle_stop" => crate::lifecycle_commands::stop::StopArgs::command(),
        "lifecycle_node_status" => crate::lifecycle_commands::StatusArgs::command(),
        "lifecycle_node_doctor" => crate::lifecycle_commands::NodeDoctorArgs::command(),
        "lifecycle_node_policy_apply" => crate::lifecycle_commands::NodePolicyApplyArgs::command(),
        "lifecycle_node_backup_create" => crate::lifecycle_credential_backup::CreateArgs::command(),
        "lifecycle_node_backup_verify" => crate::lifecycle_credential_backup::VerifyArgs::command(),
        "lifecycle_node_backup_recovery_key_create" => {
            crate::lifecycle_credential_backup::RecoveryKeyArgs::command()
        }
        "lifecycle_node_reset_execution_history" => {
            crate::lifecycle_commands::ExecutionHistoryResetArgs::command()
        }
        "lifecycle_node_reset_execution_history_scratch" => {
            crate::lifecycle_commands::ExecutionHistoryScratchArgs::command()
        }
        "lifecycle_node_reset_authorization" => {
            crate::lifecycle_commands::NodeAuthResetArgs::command()
        }
        "lifecycle_node_authorization_revoke" => {
            crate::lifecycle_commands::NodeAuthRevokeArgs::command()
        }
        "lifecycle_node_authorization_export_revocations" => {
            crate::lifecycle_credential_backup::ExportArgs::command()
        }
        "lifecycle_node_reset_accounting_ledger" => {
            crate::lifecycle_commands::NodeAccountingLedgerResetArgs::command()
        }
        "lifecycle_node_reset_replay_indexes" => {
            crate::lifecycle_commands::NodeReplayResetArgs::command()
        }
        "lifecycle_node_reset_external_content_bindings" => {
            crate::lifecycle_commands::NodeExternalContentResetArgs::command()
        }
        "lifecycle_node_reset_bundle_events" => {
            crate::lifecycle_commands::NodeBundleEventResetArgs::command()
        }
        "lifecycle_node_large_objects_purge_quarantine" => {
            crate::lifecycle_commands::NodeLargeObjectQuarantinePurgeArgs::command()
        }
        "lifecycle_node_reset_policy_generation" => {
            crate::lifecycle_commands::NodePolicyGenerationResetArgs::command()
        }
        "lifecycle_node_capacity_reissue" => {
            crate::lifecycle_commands::NodeCapacityReissueArgs::command()
        }
        "lifecycle_node_capacity_repair_account" => {
            crate::lifecycle_commands::NodeCapacityRepairAccountArgs::command()
        }
        "lifecycle_node_capacity_reanchor" => {
            crate::lifecycle_commands::NodeCapacityReanchorArgs::command()
        }
        "lifecycle_node_offline_operation_facts" => {
            crate::lifecycle_commands::NodeOfflineFactsArgs::command()
        }
        "lifecycle_node_offline_operation_sign" => {
            crate::lifecycle_offline_operation::SignArgs::command()
        }
        "lifecycle_node_offline_operation_submit" => {
            crate::lifecycle_offline_operation::SubmitArgs::command()
        }
        "lifecycle_node_offline_operation_list" => {
            crate::lifecycle_offline_operation::ListArgs::command()
        }
        "lifecycle_node_allow_restart" => {
            crate::lifecycle_commands::NodeAllowRestartArgs::command()
        }
        "lifecycle_node_substrate_digest" => {
            crate::lifecycle_commands::NodeSubstrateDigestArgs::command()
        }
        "lifecycle_node_authority_log_check" => crate::authority_log_check::Args::command(),
        "lifecycle_node_authority_log_examine" => crate::authority_log_examine::Args::command(),
        "lifecycle_node_sign_edit" => crate::node_sign_edit::Args::command(),
        "lifecycle_node_bundle_state_export" => {
            crate::lifecycle_bundle_state::ExportArgs::command()
        }
        "lifecycle_node_bundle_state_import" => {
            crate::lifecycle_bundle_state::ImportArgs::command()
        }
        "lifecycle_node_bundle_state_remove" => {
            crate::lifecycle_bundle_state::RemoveArgs::command()
        }
        "lifecycle_node_bundle_release_abandon_record" => {
            crate::lifecycle_release_records::AbandonArgs::command()
        }
        "lifecycle_node_bundle_staging_apply" => {
            crate::lifecycle_bundle_staging::ApplyArgs::command()
        }
        "lifecycle_node_bundle_staging_apply_plan" => {
            crate::lifecycle_bundle_staging::ApplyPlanArgs::command()
        }
        "lifecycle_registry_add" => crate::lifecycle_registry::AddArgs::command(),
        "lifecycle_registry_remove" => crate::lifecycle_registry::RemoveArgs::command(),
        "lifecycle_trust_principal_pin" => crate::lifecycle_trust::PrincipalPinArgs::command(),
        "lifecycle_trust_principal_unpin" => crate::lifecycle_trust::PrincipalUnpinArgs::command(),
        "lifecycle_trust_pin" => crate::lifecycle_trust::PinArgs::command(),
        "lifecycle_trust_scope" => crate::lifecycle_trust::ScopeArgs::command(),
        "lifecycle_trust_retire" => crate::lifecycle_trust::RetireArgs::command(),
        "lifecycle_trust_revoke" => crate::lifecycle_trust::RevokeArgs::command(),
        "lifecycle_trust_succeed" => crate::lifecycle_trust::SucceedArgs::command(),
        "lifecycle_trust_succession_statement" => {
            crate::lifecycle_trust::SuccessionStatementArgs::command()
        }
        "lifecycle_project_register" => crate::lifecycle_project::RegisterArgs::command(),
        "lifecycle_project_unregister" => crate::lifecycle_project::UnregisterArgs::command(),
        "lifecycle_project_move" => crate::lifecycle_project::MoveArgs::command(),
        "lifecycle_node_host_access_revoke" => {
            crate::lifecycle_host_access::HostAccessRevokeArgs::command()
        }
        "lifecycle_node_host_access_list" => {
            crate::lifecycle_host_access::HostAccessListArgs::command()
        }
        "lifecycle_node_bundle_set_update" => crate::bundle_set_update::Args::command(),
        "lifecycle_node_host_retire" => crate::lifecycle_commands::NodeHostRetireArgs::command(),
        "lifecycle_node_upgrade" => crate::node_upgrade::NodeUpgradeArgs::command(),
        "lifecycle_node_host_access_grant" => {
            crate::lifecycle_host_access::HostAccessGrantArgs::command()
        }
        "lifecycle_identity" => crate::lifecycle_commands::IdentityArgs::command(),
        #[cfg(feature = "model-provider-setup")]
        "lifecycle_setup" => crate::lifecycle_commands::SetupArgs::command(),
        "lifecycle_node_operator_rotate" => crate::lifecycle_key_rotation::OperatorArgs::command(),
        "lifecycle_node_authoring_rotate" => {
            crate::lifecycle_key_rotation::AuthoringArgs::command()
        }
        "lifecycle_binaries_record" => crate::lifecycle_binaries_record::RecordArgs::command(),
        "lifecycle_binaries_verify" => crate::lifecycle_binaries_verify::VerifyArgs::command(),
        "lifecycle_bundle_resign" => crate::lifecycle_bundle_resign::ResignArgs::command(),
        "lifecycle_bundle_seal" => crate::lifecycle_bundle_seal::SealArgs::command(),
        "lifecycle_node_external_execution_compose" => crate::lifecycle_external_compose::ExternalComposeArgs::command(),
        "lifecycle_node_external_execution_qualification_session_compose" => crate::lifecycle_external_qualification_compose::QualificationSessionComposeArgs::command(),
        "lifecycle_node_external_execution_snapshot_compose" => crate::lifecycle_external_snapshot_compose::SnapshotComposeArgs::command(),
        "lifecycle_node_external_execution_snapshot_qualification_compose" => crate::lifecycle_external_snapshot_compose::SnapshotQualificationComposeArgs::command(),
        "lifecycle_node_external_execution_recompose" => crate::lifecycle_external_recompose::RecomposeArgs::command(),
        "lifecycle_node_external_execution_retire" => crate::lifecycle_external_retire::RetireArgs::command(),
        "lifecycle_node_external_execution_provision_credential" => crate::lifecycle_external_credential::ExternalProvisionCredentialArgs::command(),
        "lifecycle_external_content_product_publish" => crate::product_publish::Args::command(),
        "lifecycle_codex_login_device" => crate::codex_device_login::Args::command(),
        "lifecycle_node_rename" => crate::node_rename_command::Args::command(),
        // The help screens read their few flags by hand; these name them.
        "help_screen" => clap::Command::new("help")
            .disable_help_flag(true)
            .arg_required_else_help(true)
            .arg(clap::Arg::new("plain").long("plain").action(clap::ArgAction::SetTrue))
            .arg(clap::Arg::new("all").long("all").action(clap::ArgAction::SetTrue))
            .arg(clap::Arg::new("app-root").long("app-root")),
        "commands_screen" => {
            clap::Command::new("help")
                .disable_help_flag(true)
                .arg_required_else_help(true)
                .arg(clap::Arg::new("app-root").long("app-root"))
        }
        other => panic!("package handler {other} has no parser named in this test"),
    }
}

/// The long flags `handler` parses, from its own argument parser.
fn parsed_flags(handler: &str) -> std::collections::BTreeSet<String> {
    handler_parser(handler)
        .get_arguments()
        .filter_map(|argument| argument.get_long())
        .map(|long| format!("--{long}"))
        .collect()
}

/// Every command item file the shipped bundles carry.
fn shipped_command_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    for bundle in std::fs::read_dir(workspace().join("bundles")).unwrap() {
        let commands = bundle.unwrap().path().join(".ryeos/node/commands");
        let Ok(entries) = std::fs::read_dir(&commands) else {
            continue;
        };
        files.extend(entries.map(|entry| entry.unwrap().path()));
    }
    files.sort();
    files
}

/// The shipped item whose dispatch names `handler`.
fn shipped_item_for(handler: &str) -> ryeos_runtime::CommandDef {
    let mut found = Vec::new();
    for path in shipped_command_files() {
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
    for handler in PACKAGE_HANDLERS {
        let command = handler_parser(handler.name);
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

/// A default a verb takes when the command names none is its item's, so no
/// flag of a package handler's parser carries a clap default. A switch's
/// implied `false` is no default.
#[test]
fn no_package_handler_flag_carries_a_clap_default() {
    for handler in PACKAGE_HANDLERS {
        let command = handler_parser(handler.name);
        for argument in command.get_arguments() {
            let switch = matches!(
                argument.get_action(),
                clap::ArgAction::SetTrue
                    | clap::ArgAction::SetFalse
                    | clap::ArgAction::Count
                    | clap::ArgAction::Help
                    | clap::ArgAction::Version
            );
            assert!(
                switch || argument.get_default_values().is_empty(),
                "{}: --{} carries the clap default {:?}; move it into the item's settings",
                handler.name,
                argument.get_id(),
                argument.get_default_values()
            );
        }
    }
}

/// Every handler is named by exactly one shipped item, whose settings its
/// check accepts; every shipped package item names a handler this binary
/// has.
#[test]
fn every_shipped_package_item_has_its_handler_and_settings_its_handler_reads() {
    for handler in PACKAGE_HANDLERS {
        let item = shipped_item_for(handler.name);
        (handler.check_settings)(&item).unwrap_or_else(|error| panic!("{}: {error}", item.name));
    }
    for path in shipped_command_files() {
        let text = std::fs::read_to_string(&path).unwrap();
        let command: ryeos_runtime::CommandDef = serde_yaml::from_str(&text)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        if let ryeos_runtime::CommandDispatch::LocalHandler {
            handler,
            resolve: ryeos_runtime::CommandResolve::Package,
            availability,
            ..
        } = &command.dispatch
        {
            assert!(
                availability.is_some(),
                "{}: no availability",
                path.display()
            );
            // Only setup's handler is left out of a build, without
            // `model-provider-setup`.
            let optional = handler == "lifecycle_setup" && !cfg!(feature = "model-provider-setup");
            assert!(
                optional || PACKAGE_HANDLERS.iter().any(|known| known.name == handler),
                "{}: names the handler {handler}, which this binary does not have",
                path.display()
            );
        }
    }
}

/// The shipped init item, as the package loader gives it.
fn shipped_init_item() -> CommandDef {
    let path = workspace().join("bundles/core/.ryeos/node/commands/init.yaml");
    let mut item: CommandDef =
        serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    item.name = "init".to_owned();
    item.source_file = path;
    item
}

/// The plan a first run with `tail` builds on a machine whose init system
/// is `init_system`, from the repository's tree.
fn first_run_plan(
    tail: &[&str],
    init_system: lillux::host_floor::InitSystem,
) -> super::super::first_run_plan::FirstRunPlan {
    let source = workspace().join("bundles");
    let trust = workspace().join("bundles/.ryeos/PUBLISHER_TRUST.toml");
    let mut tail = words(tail);
    tail.extend(["--trust-file".to_owned(), trust.display().to_string()]);
    let argv = init_argv(
        &tail,
        &settings("standard"),
        &source,
        init_system.has_host_service_adapter(),
        &|_| false,
    )
    .unwrap();
    let args = InitArgs::try_parse_from(&argv).unwrap();
    build_plan(&shipped_init_item(), &tail, &args, &source, init_system).unwrap()
}

fn line<'a>(plan: &'a super::super::first_run_plan::FirstRunPlan, label: &str) -> &'a str {
    &plan
        .lines
        .iter()
        .find(|line| line.label == label)
        .unwrap_or_else(|| panic!("no {label} line"))
        .value
}

#[test]
fn the_shipped_first_run_plan_names_the_item_the_profile_and_their_signers() {
    use lillux::host_floor::InitSystem;
    let with = first_run_plan(&[], InitSystem::Runit);
    let without = first_run_plan(&[], InitSystem::None);
    for plan in [&with, &without] {
        assert_eq!(line(plan, "profile"), "standard");
        assert_eq!(line(plan, "whether the node can be sealed"), "no");
        assert!(
            plan.item
                .path
                .ends_with("core/.ryeos/node/commands/init.yaml")
        );
        assert!(
            plan.profile_file
                .path
                .ends_with("init/profiles/standard.yaml")
        );
        assert_eq!(plan.item.content_hash.len(), lillux::HASH_HEX_LEN);
        assert!(
            plan.item.signer.starts_with("fp:") || plan.item.signer.len() == lillux::HASH_HEX_LEN
        );
        assert_eq!(
            plan.item.signer, plan.profile_file.signer,
            "one publisher signs both"
        );
    }
    assert_eq!(line(&with, "host class"), "local");
    assert!(with.sandbox.is_none());
    assert_eq!(line(&without, "host class"), "hosted");
    assert!(
        without
            .sandbox
            .as_deref()
            .unwrap()
            .contains("policies.isolation.policy.host_classes.hosted.mode"),
        "{:?}",
        without.sandbox
    );
    // A flag names itself as the source of its value.
    let flagged = first_run_plan(
        &[
            "--node-profile",
            "standard",
            "--host-class",
            "local_unconfined",
        ],
        InitSystem::Runit,
    );
    assert_eq!(line(&flagged, "host class"), "local_unconfined");
    assert_eq!(
        flagged
            .lines
            .iter()
            .find(|line| line.label == "host class")
            .unwrap()
            .from,
        super::super::first_run_plan::Origin::Flag("--host-class".to_owned())
    );
    assert_eq!(
        flagged.lines[0].from,
        super::super::first_run_plan::Origin::Flag("--node-profile".to_owned())
    );
    assert!(flagged.sandbox.is_some(), "the opt-out runs unsandboxed");
}

#[test]
fn with_no_terminal_a_first_run_is_refused_until_the_plan_is_confirmed() {
    use super::super::first_run_plan::PlanStep;
    let plan = || first_run_plan(&[], lillux::host_floor::InitSystem::None);
    let console = crate::tty::Console::detect(true);
    let refused = settle_plan(
        PlanStep::Refuse(plan()),
        true,
        &console,
        &mut std::io::empty(),
    )
    .err()
    .expect("refused");
    let CliError::Refused(refusal) = &refused else {
        panic!("{refused:?}");
    };
    assert_eq!(refusal.code(), "init_plan_unconfirmed");
    assert!(refused.to_string().contains("no terminal"), "{refused}");
    let json = refused.json_error();
    assert!(json.to_string().contains("--confirm-plan"), "{json}");
    assert_eq!(
        json["error"]["details"]["plan"]["lines"][0]["value"],
        "standard"
    );
    match settle_plan(
        PlanStep::Confirmed(plan()),
        true,
        &console,
        &mut std::io::empty(),
    )
    .unwrap()
    {
        Settled::Go(Some(json)) => assert_eq!(json["lines"][0]["value"], "standard"),
        _ => panic!("a confirmed plan goes on, carrying the plan"),
    }
    assert!(matches!(
        settle_plan(PlanStep::None, true, &console, &mut std::io::empty()).unwrap(),
        Settled::Go(None)
    ));
}

#[test]
fn on_a_terminal_the_plan_asks_and_only_a_yes_goes_on() {
    use super::super::first_run_plan::PlanStep;
    let plan = || first_run_plan(&[], lillux::host_floor::InitSystem::None);
    let console = crate::tty::Console::detect(true);
    for reply in ["\n", "", "n\n", "no\n", "maybe\n"] {
        assert!(
            matches!(
                settle_plan(
                    PlanStep::Ask(plan()),
                    false,
                    &console,
                    &mut reply.as_bytes()
                )
                .unwrap(),
                Settled::Declined
            ),
            "{reply:?} writes nothing"
        );
    }
    for reply in ["y\n", "Y\n", "yes\n"] {
        match settle_plan(
            PlanStep::Ask(plan()),
            false,
            &console,
            &mut reply.as_bytes(),
        )
        .unwrap()
        {
            Settled::Go(Some(json)) => assert_eq!(json["lines"][0]["value"], "standard"),
            _ => panic!("{reply:?} initialises the node as planned"),
        }
    }
}

/// The long flags the shipped init item lists under `help.options`.
fn init_item_flags() -> std::collections::BTreeSet<String> {
    let path = workspace().join("bundles/core/.ryeos/node/commands/init.yaml");
    let item: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    item["help"]["options"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|option| option["flag"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn the_shipped_init_item_and_the_init_arguments_name_the_same_flags() {
    use clap::CommandFactory;
    let parsed: std::collections::BTreeSet<String> = InitArgs::command()
        .get_arguments()
        .filter_map(|arg| arg.get_long().map(|long| format!("--{long}")))
        .collect();
    let listed = init_item_flags();
    assert_eq!(
        listed.difference(&parsed).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "the item lists a flag the init arguments do not parse"
    );
    assert_eq!(
        parsed.difference(&listed).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "the init arguments parse a flag the item does not list"
    );
}

#[test]
fn the_node_name_flag_is_listed_public_and_reaches_the_init_arguments() {
    let path = workspace().join("bundles/core/.ryeos/node/commands/init.yaml");
    let item: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let summary = item["help"]["options"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|option| option["flag"] == "--node-name")
        .expect("the item lists --node-name")["summary"]
        .as_str()
        .unwrap();
    assert!(summary.contains("Public to anyone who can reach the node"));
    let args = InitArgs::try_parse_from(["--node-name", "kitchen"]).unwrap();
    assert_eq!(args.node_name.as_deref(), Some("kitchen"));
}
