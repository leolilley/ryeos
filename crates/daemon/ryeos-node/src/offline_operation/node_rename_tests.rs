//! `node.rename` applied the way a start applies it: the operator's signed
//! request is judged by the one check, and the node key signs the new
//! public identity document.

use ryeos_node_runtime::identity::NodeIdentity;
use serde_json::json;
use std::collections::BTreeMap;

use super::node_space_edit::policy_tests::initialized;

fn document(root: &std::path::Path) -> ryeos_node_runtime::identity::PublicIdentityDoc {
    NodeIdentity::load_public_identity(&ryeos_engine::trust::node_public_identity_path(root))
        .unwrap()
}

#[test]
fn a_signed_rename_gives_the_document_the_name_and_a_later_one_replaces_it() {
    let node = initialized();
    assert_eq!(document(&node.root).node_name, None);

    node.operator_request(
        "node.rename",
        json!({ "node_name": "kitchen" }),
        BTreeMap::new(),
    );
    let report = node.apply_report();
    assert_eq!(report.applied.len(), 1, "{:?}", report.refused);
    let doc = document(&node.root);
    assert_eq!(doc.node_name.as_deref(), Some("kitchen"));
    doc.verified_fingerprint().unwrap();

    node.operator_request(
        "node.rename",
        json!({ "node_name": "garage" }),
        BTreeMap::new(),
    );
    let report = node.apply_report();
    assert_eq!(report.applied.len(), 1, "{:?}", report.refused);
    let doc = document(&node.root);
    assert_eq!(doc.node_name.as_deref(), Some("garage"));
    doc.verified_fingerprint().unwrap();
}
