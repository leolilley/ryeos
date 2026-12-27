use std::path::Path;

use ryeos_engine::kind_registry::KindRegistry;

use super::own_space::{OWN_BUNDLE_ITEM_NOT_RUN_RESOLVED, refuse_items_a_run_does_not_resolve};

/// The live kind registry after the node's boot builders have walked their
/// directories, which is the state an installing node holds.
fn kinds_after_boot() -> KindRegistry {
    let kinds = ryeos_engine::test_support::load_live_kind_registry();
    let trust = ryeos_engine::test_support::live_trust_store();
    ryeos_engine::parsers::ParserRegistry::load_base(&[], &trust, &kinds).unwrap();
    ryeos_engine::runtime_registry::RuntimeRegistry::build_from_bundles(&[], &trust, &kinds)
        .unwrap();
    ryeos_engine::handlers::HandlerRegistry::load_base_for_authoring(&[], &trust, &kinds).unwrap();
    ryeos_engine::protocols::ProtocolRegistry::load_base(&[], &trust, &kinds).unwrap();
    kinds
}

fn plant(root: &Path, relative: &str) {
    let path = root.join(ryeos_engine::AI_DIR).join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, "x").unwrap();
}

fn directory(kinds: &KindRegistry, kind: &str) -> String {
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

/// The answer comes from what the builders claimed, not from a name: before a
/// builder has walked its directory nothing claims the kind.
#[test]
fn a_kind_is_refused_only_once_a_boot_builder_has_claimed_it() {
    let kinds = ryeos_engine::test_support::load_live_kind_registry();
    let root = tempfile::tempdir().unwrap();
    plant(
        root.path(),
        &format!("{}/own/item.yaml", directory(&kinds, "handler")),
    );
    refuse_items_a_run_does_not_resolve(root.path(), &kinds).unwrap();
    let trust = ryeos_engine::test_support::live_trust_store();
    ryeos_engine::handlers::HandlerRegistry::load_base_for_authoring(&[], &trust, &kinds).unwrap();
    assert_eq!(refusal(root.path(), &kinds)["kind"], "handler");
}
