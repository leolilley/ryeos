use std::path::Path;

use ryeos_engine::kind_registry::KindRegistry;

use super::own_space::{
    OWN_BUNDLE_CLAIMS_UNSEALED, OWN_BUNDLE_ITEM_NOT_RUN_RESOLVED,
    refuse_items_a_run_does_not_resolve,
};

/// The live kind registry after the node's boot builders have walked their
/// directories, which is the state an installing node holds.
pub(super) fn kinds_after_boot() -> KindRegistry {
    let kinds = ryeos_engine::test_support::load_live_kind_registry();
    let trust = ryeos_engine::test_support::live_trust_store();
    ryeos_engine::parsers::ParserRegistry::load_base(&[], &trust, &kinds).unwrap();
    ryeos_engine::runtime_registry::RuntimeRegistry::build_from_bundles(&[], &trust, &kinds)
        .unwrap();
    ryeos_engine::handlers::HandlerRegistry::load_base_for_authoring(&[], &trust, &kinds).unwrap();
    ryeos_engine::protocols::ProtocolRegistry::load_base(&[], &trust, &kinds).unwrap();
    kinds.seal_boot_claims();
    kinds
}

pub(super) fn plant(root: &Path, relative: &str) {
    let path = root.join(ryeos_engine::AI_DIR).join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, "x").unwrap();
}

pub(super) fn directory(kinds: &KindRegistry, kind: &str) -> String {
    kinds.get(kind).unwrap().directory.clone()
}

fn refusal(root: &Path, kinds: &KindRegistry) -> serde_json::Value {
    let error = refuse_items_a_run_does_not_resolve(root, kinds).unwrap_err();
    match error.downcast_ref::<ryeos_app::handler_error::HandlerError>() {
        Some(ryeos_app::handler_error::HandlerError::Structured { code, status, body }) => {
            assert_eq!(code, OWN_BUNDLE_ITEM_NOT_RUN_RESOLVED);
            assert_eq!(*status, 422);
            body.clone()
        }
        other => panic!("expected the structured own-space refusal, got {other:?}"),
    }
}

#[test]
fn a_bundle_of_items_a_run_resolves_installs() {
    let kinds = kinds_after_boot();
    let root = tempfile::tempdir().unwrap();
    for kind in ["tool", "directive", "knowledge", "graph"] {
        plant(
            root.path(),
            &format!("{}/item.txt", directory(&kinds, kind)),
        );
    }
    refuse_items_a_run_does_not_resolve(root.path(), &kinds).unwrap();
}

#[test]
fn an_item_a_boot_builder_claims_is_refused_naming_it_and_its_kind() {
    let kinds = kinds_after_boot();
    for kind in ["handler", "protocol", "runtime", "parser"] {
        let root = tempfile::tempdir().unwrap();
        let relative = format!("{}/ryeos/own/item.yaml", directory(&kinds, kind));
        plant(root.path(), &relative);
        let body = refusal(root.path(), &kinds);
        assert_eq!(body["kind"], kind);
        assert_eq!(body["item"], format!(".ryeos/{relative}"));
    }
}

#[test]
fn an_item_whose_kind_ends_in_the_node_process_is_refused() {
    let kinds = kinds_after_boot();
    let root = tempfile::tempdir().unwrap();
    plant(
        root.path(),
        &format!("{}/own/service.yaml", directory(&kinds, "service")),
    );
    assert_eq!(refusal(root.path(), &kinds)["kind"], "service");
}

#[test]
fn anything_under_the_nodes_own_space_is_refused() {
    let kinds = kinds_after_boot();
    for relative in ["roles/own.yaml", "routes/own.yaml", "commands/own.yaml"] {
        let root = tempfile::tempdir().unwrap();
        plant(
            root.path(),
            &format!("{}/{relative}", directory(&kinds, "node")),
        );
        assert_eq!(refusal(root.path(), &kinds)["kind"], "node");
    }
}

#[test]
fn the_first_offending_item_is_the_one_named() {
    let kinds = kinds_after_boot();
    let root = tempfile::tempdir().unwrap();
    plant(
        root.path(),
        &format!("{}/b/item.yaml", directory(&kinds, "service")),
    );
    plant(
        root.path(),
        &format!("{}/a/item.yaml", directory(&kinds, "handler")),
    );
    let body = refusal(root.path(), &kinds);
    assert_eq!(body["kind"], "handler");
}

/// A registry whose claims are not sealed refuses every install, whatever it
/// carries: a preflight, inspect or sign registry never finished the node's
/// boot build.
#[test]
fn a_registry_whose_claims_are_not_sealed_refuses_the_install() {
    let kinds = ryeos_engine::test_support::load_live_kind_registry();
    let root = tempfile::tempdir().unwrap();
    plant(
        root.path(),
        &format!("{}/own/item.txt", directory(&kinds, "tool")),
    );
    let error = refuse_items_a_run_does_not_resolve(root.path(), &kinds).unwrap_err();
    match error.downcast_ref::<ryeos_app::handler_error::HandlerError>() {
        Some(ryeos_app::handler_error::HandlerError::Structured { code, .. }) => {
            assert_eq!(code, OWN_BUNDLE_CLAIMS_UNSEALED);
        }
        other => panic!("expected the unsealed refusal, got {other:?}"),
    }
    // The registry a handler item is refused by is the same one, once sealed.
    let trust = ryeos_engine::test_support::live_trust_store();
    ryeos_engine::handlers::HandlerRegistry::load_base_for_authoring(&[], &trust, &kinds).unwrap();
    kinds.seal_boot_claims();
    let handler = tempfile::tempdir().unwrap();
    plant(
        handler.path(),
        &format!("{}/own/item.yaml", directory(&kinds, "handler")),
    );
    assert_eq!(refusal(handler.path(), &kinds)["kind"], "handler");
}

/// A kind planted into the registry that no builder claims and that runs as a
/// separate process installs; one that ends in the node's process does not.
/// The answer is not a list of kind names.
#[test]
fn a_planted_kind_no_builder_claims_installs_and_a_planted_in_process_kind_does_not() {
    use lillux::crypto::Ed25519SigningKey;
    use ryeos_engine::trust::{TrustStore, TrustedSigner};

    let schemas = tempfile::tempdir().unwrap();
    let key = Ed25519SigningKey::from_seed(&[7u8; 32]);
    let verifying = key.public_key();
    let trust = TrustStore::from_signers(vec![TrustedSigner {
        fingerprint: ryeos_engine::trust::compute_fingerprint(&verifying),
        verifying_key: verifying,
        label: None,
    }]);
    let common = "formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composed_value_contract:
  root_type: mapping
  required: {}
effective_trust:
  include_references: false
resolution: []
composer: handler:ryeos/core/identity
";
    let planted = [
        (
            "widget",
            format!("location:\n  directory: widgets\n{common}"),
        ),
        (
            "gadget",
            format!(
                "location:\n  directory: gadgets\nexecution:\n  terminator:\n    kind: in_process\n    registry: services\n{common}"
            ),
        ),
    ];
    for (name, yaml) in planted {
        let dir = schemas.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(format!("{name}.kind-schema.yaml")),
            lillux::signature::sign_content(&yaml, &key, "#", None),
        )
        .unwrap();
    }
    let kinds = KindRegistry::load_base(&[schemas.path().to_path_buf()], &trust).unwrap();
    kinds.seal_boot_claims();

    let widget = tempfile::tempdir().unwrap();
    plant(widget.path(), "widgets/own/item.yaml");
    refuse_items_a_run_does_not_resolve(widget.path(), &kinds).unwrap();

    let gadget = tempfile::tempdir().unwrap();
    plant(gadget.path(), "gadgets/own/item.yaml");
    assert_eq!(refusal(gadget.path(), &kinds)["kind"], "gadget");
}
