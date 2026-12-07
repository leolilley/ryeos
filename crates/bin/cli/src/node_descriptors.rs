use std::path::Path;

use anyhow::Context;
use ryeos_app::node_config::loader::NodeConfigLoader;
use ryeos_app::node_config::{NodeConfigSnapshot, NodeConfigTable};
use ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader;
use ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority;
use ryeos_node_runtime::node_policy::{NodePolicySnapshot, NodePolicyTable};
use ryeos_runtime::{CommandDef, CommandDispatch};

#[derive(Debug, Clone)]
pub struct LoadedCommandDescriptor {
    pub command: CommandDef,
    pub tokens: Vec<String>,
    pub description: String,
}

impl LoadedCommandDescriptor {
    pub fn execute_ref(&self) -> Option<&str> {
        match &self.command.dispatch {
            CommandDispatch::ExecuteRef { execute, .. } => Some(execute.as_str()),
            _ => None,
        }
    }
}

pub fn load_verified_snapshot(app_root: &Path) -> anyhow::Result<NodeConfigSnapshot> {
    let trust_store = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .context("load trust store for verified node config")?;
    load_verified_snapshot_with_trust(app_root, &trust_store)
}

pub fn load_verified_snapshot_with_trust(
    app_root: &Path,
    trust_store: &ryeos_engine::trust::TrustStore,
) -> anyhow::Result<NodeConfigSnapshot> {
    let policy = load_verified_policy_snapshot_with_trust(app_root, trust_store)?;
    let bootstrap = BundleBootstrapLoader {
        app_root,
        trust_store,
    };
    let bundles = bootstrap
        .load_bundle_section()
        .context("load verified node bundle registrations")?;
    NodeConfigLoader {
        app_root,
        trust_store,
    }
    .load_full(
        &NodeConfigTable::new(),
        &bundles,
        policy.require::<CommandRegistrationAuthority>()?,
        &NodePolicyTable::new(),
    )
    .context("load verified node config")
}

pub fn load_verified_policy_snapshot(app_root: &Path) -> anyhow::Result<NodePolicySnapshot> {
    let trust_store = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .context("load trust store for verified node policy")?;
    load_verified_policy_snapshot_with_trust(app_root, &trust_store)
}

pub fn load_verified_policy_snapshot_with_trust(
    app_root: &Path,
    trust_store: &ryeos_engine::trust::TrustStore,
) -> anyhow::Result<NodePolicySnapshot> {
    ryeos_node_runtime::node_policy::load_snapshot(app_root, trust_store, &NodePolicyTable::new())
        .context("load verified node policy generation")
}

pub fn load_command_descriptors_from_snapshot(
    snapshot: &NodeConfigSnapshot,
) -> Vec<LoadedCommandDescriptor> {
    command_descriptors(&snapshot.commands)
}

/// One descriptor per command spelling: the canonical tokens and each alias.
pub fn command_descriptors(commands: &[CommandDef]) -> Vec<LoadedCommandDescriptor> {
    let mut out = Vec::new();

    for command in commands {
        out.push(LoadedCommandDescriptor {
            command: command.clone(),
            tokens: command.tokens.clone(),
            description: command.description.clone(),
        });
        for alias in &command.aliases {
            out.push(LoadedCommandDescriptor {
                command: command.clone(),
                tokens: alias.tokens.clone(),
                description: alias
                    .description
                    .clone()
                    .unwrap_or_else(|| command.description.clone()),
            });
        }
    }

    out
}

pub fn find_command(
    snapshot: &NodeConfigSnapshot,
    command_tokens: &[String],
) -> Option<LoadedCommandDescriptor> {
    load_command_descriptors_from_snapshot(snapshot)
        .into_iter()
        .find(|command| command.tokens == command_tokens)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A node root holding a key file and its self-signed public identity,
    /// whose key file header has then been swapped to name another key.
    fn node_with_a_swapped_key_file_header() -> tempfile::TempDir {
        use base64::Engine as _;
        let root = tempfile::tempdir().unwrap();
        let key_path = ryeos_engine::roots::RuntimeRoot::new(root.path().to_path_buf())
            .node_signing_key_path();
        std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();
        let node = ryeos_node_runtime::identity::NodeIdentity::create(&key_path).unwrap();
        node.write_public_identity(&ryeos_engine::trust::node_public_identity_path(root.path()))
            .unwrap();
        let other = lillux::crypto::SigningKey::from_bytes(&[47u8; 32]);
        let mut document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&key_path).unwrap()).unwrap();
        document["public"] = serde_json::Value::String(format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(other.verifying_key().as_bytes())
        ));
        std::fs::write(&key_path, serde_json::to_vec(&document).unwrap()).unwrap();
        root
    }

    /// The pre-launch policy read (`ryeos start`'s upgrade check compiles the
    /// policy through it) refuses a swapped key file header typed.
    #[test]
    fn the_pre_launch_policy_read_refuses_a_swapped_key_file_header_typed() {
        let root = node_with_a_swapped_key_file_header();
        let refused = load_verified_policy_snapshot_with_trust(
            root.path(),
            &ryeos_engine::trust::TrustStore::empty(),
        )
        .unwrap_err();
        assert_eq!(
            ryeos_node_runtime::identity::NodeIdentityRefusal::find(&refused)
                .map(ryeos_node_runtime::identity::NodeIdentityRefusal::code),
            Some(ryeos_node_runtime::identity::NODE_IDENTITY_MISMATCH),
            "{refused:#}"
        );
    }

    fn source_command(bundle: &str, file: &str) -> ryeos_runtime::CommandDef {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles")
            .join(bundle)
            .join(".ryeos/node/commands")
            .join(file);
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        serde_yaml::from_str(&source)
            .unwrap_or_else(|error| panic!("parse {}: {error}", path.display()))
    }

    #[test]
    fn exposes_snapshot_commands_without_legacy_alias_conversion() {
        let snapshot = NodeConfigSnapshot {
            stale_bindings: Vec::new(),
            external_execution: Vec::new(),
            runtime_snapshot_production: Vec::new(),
            guest_runtime_materialization: Vec::new(),
            runtime_snapshot_qualification: Vec::new(),
            bundles: vec![],
            routes: vec![],
            commands: vec![ryeos_runtime::CommandDef {
                name: "bundle-sign".into(),
                tokens: vec!["bundle".into(), "sign".into()],
                description: "Sign bundle".into(),
                aliases: vec![],
                help: None,
                arguments: vec![],
                forms: vec![ryeos_runtime::CommandArgumentForm {
                    slots: vec![ryeos_runtime::CommandArgumentSlot {
                        field: "source".into(),
                        matcher: ryeos_runtime::CommandArgumentKind::String,
                    }],
                }],
                sensitive_fields: Vec::new(),
                defaults: Default::default(),
                parameter_binding: None,
                control_flags: Vec::new(),
                project: Some(ryeos_runtime::CommandProjectPolicy {
                    resolution: ryeos_runtime::CommandProjectResolution::Optional,
                    default: ryeos_runtime::CommandProjectDefault::None,
                    no_project_flag: false,
                    request_project_path: false,
                    pin_at_admission: false,
                    bind_parameter: None,
                    bind_no_project_parameter: None,
                }),
                dispatch: ryeos_runtime::CommandDispatch::ExecuteRef {
                    execute: "tool:ryeos/core/fetch".into(),
                    availability: ryeos_runtime::CommandAvailability::Auto,
                },
                source_file: PathBuf::from("/tmp/command.yaml"),
                provenance: ryeos_runtime::CommandProvenance::default(),
            }],
        };

        let commands = load_command_descriptors_from_snapshot(&snapshot);
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].tokens, ["bundle", "sign"]);
        assert_eq!(commands[0].command.name, "bundle-sign");
        assert_eq!(commands[0].command.forms[0].slots[0].field, "source");
        assert_eq!(
            commands[0].command.project.as_ref().unwrap().resolution,
            ryeos_runtime::CommandProjectResolution::Optional
        );
    }

    #[test]
    fn subject_oriented_commands_bind_their_natural_positional_forms() {
        let cases = [
            (
                "core",
                "vault-set.yaml",
                vec!["API_KEY", "secret"],
                serde_json::json!({"name": "API_KEY", "value": "secret"}),
            ),
            (
                "core",
                "vault-delete.yaml",
                vec!["API_KEY"],
                serde_json::json!({"name": "API_KEY"}),
            ),
            (
                "core",
                "remote-bundle-install.yaml",
                vec!["prod", "knowledge"],
                serde_json::json!({"remote": "prod", "bundle_name": "knowledge"}),
            ),
            (
                "core",
                "remote-bundle-install.yaml",
                vec!["knowledge"],
                serde_json::json!({"bundle_name": "knowledge"}),
            ),
            (
                "core",
                "thread-cancel.yaml",
                vec!["T-123"],
                serde_json::json!({"thread_id": "T-123"}),
            ),
            (
                "core",
                "thread-get.yaml",
                vec!["T-123"],
                serde_json::json!({"thread_id": "T-123"}),
            ),
            (
                "core",
                "thread-chain.yaml",
                vec!["T-123"],
                serde_json::json!({"thread_id": "T-123"}),
            ),
            (
                "core",
                "thread-diagnostics.yaml",
                vec!["T-123"],
                serde_json::json!({"thread_id": "T-123"}),
            ),
            (
                "core",
                "thread-verify-attestation.yaml",
                vec!["T-123"],
                serde_json::json!({"thread_id": "T-123"}),
            ),
            (
                "core",
                "thread-children.yaml",
                vec!["T-123"],
                serde_json::json!({"thread_id": "T-123"}),
            ),
            (
                "core",
                "thread-receipts.yaml",
                vec!["T-123"],
                serde_json::json!({"thread_id": "T-123"}),
            ),
            (
                "core",
                "events-replay.yaml",
                vec!["T-123"],
                serde_json::json!({"thread_id": "T-123"}),
            ),
            (
                "core",
                "events-chain-replay.yaml",
                vec!["T-root"],
                serde_json::json!({"chain_root_id": "T-root"}),
            ),
            (
                "scheduling",
                "scheduler-pause.yaml",
                vec!["nightly"],
                serde_json::json!({"schedule_id": "nightly"}),
            ),
            (
                "scheduling",
                "scheduler-resume.yaml",
                vec!["nightly"],
                serde_json::json!({"schedule_id": "nightly"}),
            ),
            (
                "scheduling",
                "scheduler-reauthorize.yaml",
                vec!["nightly"],
                serde_json::json!({"schedule_id": "nightly"}),
            ),
            (
                "scheduling",
                "scheduler-explain.yaml",
                vec!["nightly"],
                serde_json::json!({"schedule_id": "nightly"}),
            ),
            (
                "scheduling",
                "scheduler-explain-fire.yaml",
                vec!["nightly@1700000000000"],
                serde_json::json!({"fire_id": "nightly@1700000000000"}),
            ),
            (
                "scheduling",
                "scheduler-deregister.yaml",
                vec!["nightly"],
                serde_json::json!({"schedule_id": "nightly"}),
            ),
            (
                "scheduling",
                "scheduler-show-fires.yaml",
                vec!["nightly"],
                serde_json::json!({"schedule_id": "nightly"}),
            ),
            (
                "core",
                "commands-submit.yaml",
                vec!["T-123", "cancel"],
                serde_json::json!({"thread_id": "T-123", "command_type": "cancel"}),
            ),
        ];

        for (bundle, file, argv, expected) in cases {
            let command = source_command(bundle, file);
            let argv = argv.into_iter().map(str::to_string).collect::<Vec<_>>();
            let actual = ryeos_runtime::arg_binder::bind_argv_with_command(&argv, Some(&command))
                .unwrap_or_else(|error| panic!("bind {bundle}/{file}: {error}"));
            assert_eq!(actual, expected, "unexpected binding for {bundle}/{file}");
        }
    }

    #[test]
    fn snapshot_commands_target_core_authority_items_and_bind_project_authority() {
        for (file, expected_ref, expected_availability) in [
            (
                "snapshot-create.yaml",
                "tool:core/snapshot-create",
                ryeos_runtime::CommandAvailability::Daemon,
            ),
            (
                "snapshot-log.yaml",
                "tool:core/snapshot-log",
                ryeos_runtime::CommandAvailability::Daemon,
            ),
            (
                "snapshot-show.yaml",
                "tool:core/snapshot-show",
                ryeos_runtime::CommandAvailability::Daemon,
            ),
            (
                "snapshot-status.yaml",
                "service:project/snapshot-status",
                ryeos_runtime::CommandAvailability::Both,
            ),
        ] {
            let command = source_command("core", file);
            assert!(
                matches!(
                    &command.dispatch,
                    CommandDispatch::ExecuteRef { execute, availability }
                        if execute == expected_ref && *availability == expected_availability
                ),
                "snapshot command {file} must select its existing node/callback authority owner",
            );
            let project = command
                .project
                .as_ref()
                .unwrap_or_else(|| panic!("snapshot command {file} must declare project policy"));
            assert_eq!(
                project.resolution,
                ryeos_runtime::CommandProjectResolution::Required,
                "snapshot command {file} must require live project resolution",
            );
            assert!(
                project.request_project_path,
                "snapshot command {file} must carry the resolved project into daemon execution authority",
            );
            assert_eq!(
                project.bind_parameter.as_deref(),
                Some("project_path"),
                "snapshot command {file} must satisfy the target item's required project_path",
            );
        }
    }

    #[test]
    fn remote_run_keeps_projectless_control_plane_execution_explicit() {
        let command = source_command("core", "remote-run.yaml");
        let project = command
            .project
            .as_ref()
            .expect("remote run must declare its project selector");
        assert_eq!(
            project.resolution,
            ryeos_runtime::CommandProjectResolution::Optional,
            "the service owns both projectless control-plane and project-backed execution"
        );
        assert!(
            project.no_project_flag,
            "projectless control-plane work must require the explicit selector"
        );
        assert_eq!(project.bind_parameter.as_deref(), Some("project"));
        assert!(matches!(
            &command.dispatch,
            CommandDispatch::ExecuteRef { execute, .. }
                if execute == "service:remote/run"
        ));
    }
}
