//! A completion a key signed is trusted at start only with the node's seal,
//! and a completion in the old signer form is refused by name.

use super::*;
use crate::apply_authority::{Authority, OLD_SIGNER_FORM};

fn key(seed: u8) -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[seed; 32])
}

fn key_form() -> Authority {
    Authority::Key {
        key_fingerprint: compute_fingerprint(&key(2).public_key()),
        grant_digest: "b".repeat(64),
    }
}

#[test]
fn a_key_signed_completion_needs_the_nodes_seal() {
    let (node, other) = (key(1), key(3));
    let canonical = b"completion body";
    let authority = key_form();
    let seal = node_seal_for(&authority, &node, canonical).expect("a key form is sealed");
    require_node_seal(&authority, Some(&seal), &node.public_key(), canonical).unwrap();

    // Placed on the volume with no seal: the node never installed it.
    let unsealed_error =
        require_node_seal(&authority, None, &node.public_key(), canonical).unwrap_err();
    assert_eq!(
        ryeos_node_runtime::startup_refusal::StartupRefused::find(&unsealed_error)
            .map(ryeos_node_runtime::startup_refusal::StartupRefused::code),
        Some("init_completion_unsealed"),
        "an unsealed completion is a start refusal"
    );
    let unsealed = unsealed_error.to_string();
    assert!(
        unsealed.starts_with("init_completion_unsealed"),
        "{unsealed}"
    );

    // A seal by any key but the node's, or over other bytes, is refused.
    let forged = node_seal_for(&authority, &other, canonical).unwrap();
    let refused = require_node_seal(&authority, Some(&forged), &node.public_key(), canonical)
        .unwrap_err()
        .to_string();
    assert!(refused.starts_with("init_completion_unsealed"), "{refused}");
    let moved = require_node_seal(&authority, Some(&seal), &node.public_key(), b"another body")
        .unwrap_err()
        .to_string();
    assert!(moved.starts_with("init_completion_unsealed"), "{moved}");
}

#[test]
fn a_node_signed_completion_carries_no_seal_and_needs_none() {
    let node = key(1);
    for authority in [
        Authority::Node,
        Authority::NodeUnderRequest {
            request_digest: "c".repeat(64),
            proof_digest: None,
        },
    ] {
        assert_eq!(node_seal_for(&authority, &node, b"body"), None);
        require_node_seal(&authority, None, &node.public_key(), b"body").unwrap();
    }
}

#[test]
fn a_stored_completion_in_the_old_signer_form_is_refused_at_start_by_name() {
    let root = tempfile::tempdir().unwrap();
    let path = init_completion_path(root.path());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        &path,
        serde_json::to_vec(&serde_json::json!({
            "body": {
                "schema": INIT_COMPLETION_SCHEMA,
                "authority": { "signed_by": "operator" },
            },
            "signature": "ed25519:AAAA",
        }))
        .unwrap(),
    )
    .unwrap();
    let Err(refused) = verify_init_completion(root.path()) else {
        panic!("an old-form completion is refused")
    };
    let refused = format!("{refused:#}");
    assert!(refused.contains(OLD_SIGNER_FORM), "{refused}");
    assert!(refused.contains("ryeos init"), "{refused}");
}

#[test]
fn an_old_form_completion_is_a_start_refusal_and_an_unreadable_one_is_not() {
    use ryeos_node_runtime::startup_refusal::StartupRefused;
    let root = tempfile::tempdir().unwrap();
    let path = init_completion_path(root.path());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        &path,
        serde_json::to_vec(&serde_json::json!({
            "body": {
                "schema": INIT_COMPLETION_SCHEMA,
                "authority": { "signed_by": "operator" },
            },
            "signature": "ed25519:AAAA",
        }))
        .unwrap(),
    )
    .unwrap();
    let error = verify_init_completion(root.path()).expect_err("an old-form completion");
    let refused = StartupRefused::find(&error).expect("what the file says is a start refusal");
    assert_eq!(refused.code(), OLD_SIGNER_FORM);
    assert!(error.to_string().starts_with(OLD_SIGNER_FORM), "{error:#}");

    // A schema older than this build reads is one too, by its own code.
    std::fs::write(
        &path,
        serde_json::to_vec(
            &serde_json::json!({ "body": { "schema": "ryeos.init.completion/v0" } }),
        )
        .unwrap(),
    )
    .unwrap();
    let error = verify_init_completion(root.path()).expect_err("an old-shape completion");
    assert_eq!(
        StartupRefused::find(&error).map(StartupRefused::code),
        Some("init_completion_old_shape"),
        "{error:#}"
    );

    // A record that cannot be read as a file at all (a directory where the
    // document should be) is a plain failure the supervisor may retry.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let error = verify_init_completion(root.path()).expect_err("no readable completion");
    assert!(StartupRefused::find(&error).is_none(), "{error:#}");
}

#[test]
fn every_completion_refusal_shows_text_that_begins_with_its_code_through_any_context() {
    use ryeos_node_runtime::startup_refusal::StartupRefused;
    let shown = |error: anyhow::Error| {
        StartupRefused::shown(&error.context("settle authority acts").context("start"))
    };
    let old_shape = refuse_old_completion(br#"{"body":{"schema":"old"}}"#).unwrap_err();
    assert!(shown(old_shape).starts_with("init_completion_old_shape"));
    let old_signer = refuse_old_completion(
        format!(
            r#"{{"body":{{"schema":"{INIT_COMPLETION_SCHEMA}","authority":{{"signed_by":"operator"}}}}}}"#
        )
        .as_bytes(),
    )
    .unwrap_err();
    assert!(shown(old_signer).starts_with(OLD_SIGNER_FORM));
    let node = key(1);
    let unsealed =
        require_node_seal(&key_form(), None, &node.public_key(), b"completion body").unwrap_err();
    assert!(shown(unsealed).starts_with("init_completion_unsealed"));
}
