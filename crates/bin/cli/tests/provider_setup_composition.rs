//! Core lifecycle commands remain available without provider setup implementation.

#[test]
fn provider_command_selection_preserves_core_lifecycle() {
    let commands = ryeos_cli::lifecycle_commands::local_command_descriptors();
    assert_eq!(
        commands.iter().any(|command| command.tokens == ["setup"]),
        cfg!(feature = "model-provider-setup")
    );
    // `init`, `node doctor` and `node status` are command items of the
    // installed package, not built-ins: the core bundle ships them.
    assert!(
        commands
            .iter()
            .any(|command| command.tokens == ["identity"]),
        "missing Core command identity"
    );
    let core = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/core/.ryeos/node/commands");
    for item in ["init.yaml", "node-doctor.yaml", "node-status.yaml"] {
        assert!(core.join(item).is_file(), "the core bundle ships {item}");
    }
}
