//! Core lifecycle commands remain available without provider setup implementation.

#[test]
fn provider_command_selection_preserves_core_lifecycle() {
    let handlers = ryeos_cli::package_dispatch::BOOTSTRAP_HANDLERS;
    assert_eq!(
        handlers
            .iter()
            .any(|handler| handler.name == "lifecycle_setup"),
        cfg!(feature = "model-provider-setup")
    );
    assert!(
        handlers
            .iter()
            .any(|handler| handler.name == "lifecycle_identity"),
        "missing Core command identity"
    );
    // `setup`, `identity`, `init`, `node doctor` and `node status` are
    // command items of the installed package, not built-ins: the core bundle
    // ships them, with or without provider setup built.
    let core = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/core/.ryeos/node/commands");
    for item in [
        "setup.yaml",
        "identity.yaml",
        "init.yaml",
        "node-doctor.yaml",
        "node-status.yaml",
    ] {
        assert!(core.join(item).is_file(), "the core bundle ships {item}");
    }
}
