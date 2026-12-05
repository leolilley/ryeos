//! One-off helper to migrate kind schemas to handler refs and re-sign.
//!
//! Reads each *.kind-schema.yaml under
//! bundles/core/.ryeos/node/engine/kinds/, strips the signature
//! line, rewrites the `composer:` field from the old native-handler
//! ID style (`ryeos/core/<name_with_underscores>`) to the canonical
//! handler ref (`handler:ryeos/core/<name-with-hyphens>`), and re-signs
//! with the platform-author key.
//!
//! Run with:
//!   cargo run -p ryeos-core-tools --example migrate_composer_refs

use std::fs;
use std::path::PathBuf;

use lillux::signature::{sign_content, strip_signature_lines};
use ryeos_core_tools::actions::build_bundle::load_signing_key;

fn main() {
    let key_path = ryeos_engine::roots::runtime_root()
        .expect("resolve app root")
        .operator_signing_key_path();
    let kinds_dir = PathBuf::from("bundles/core/.ryeos/node/engine/kinds");
    let kinds = [
        "config",
        "directive",
        "graph",
        "handler",
        "knowledge",
        "node",
        "parser",
        "runtime",
        "service",
        "tool",
    ];

    let targets: Vec<String> = kinds
        .iter()
        .map(|kind| format!("{kind}.kind-schema.yaml"))
        .collect();
    let (sk, _consent) = load_signing_key(&key_path, &targets, None).expect("load signing key");

    let mappings = [
        (
            "ryeos/core/extends_chain",
            "handler:ryeos/core/extends-chain",
        ),
        ("ryeos/core/identity", "handler:ryeos/core/identity"),
    ];

    for kind in kinds {
        let path = kinds_dir
            .join(kind)
            .join(format!("{kind}.kind-schema.yaml"));
        let raw =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e:#}", path.display()));
        let body = strip_signature_lines(&raw);

        let mut new_body = body.clone();
        let mut changed = false;
        for (from, to) in mappings {
            let from_line = format!("composer: {from}\n");
            let to_line = format!("composer: {to}\n");
            if new_body.contains(&from_line) {
                new_body = new_body.replace(&from_line, &to_line);
                changed = true;
                println!("{}: {from} -> {to}", path.display());
                break;
            }
        }
        if !changed {
            println!("{}: no change", path.display());
            continue;
        }

        let signed = sign_content(&new_body, &sk, "#", None);
        fs::write(&path, signed).expect("write signed");
    }
}
