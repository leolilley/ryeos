use super::*;
use lillux::crypto::Ed25519SigningKey;

fn header(field: &str, key: &Ed25519SigningKey) -> SignatureHeader {
    SignatureHeader {
        timestamp: "2026-12-24T00:00:00Z".to_owned(),
        content_hash: "ab".repeat(32),
        signature_b64: field.to_owned(),
        signer_fingerprint: lillux::signature::compute_fingerprint(&key.public_key()),
    }
}

#[test]
fn a_signature_in_the_form_used_before_the_envelope_names_its_code_and_the_set_up_again_step() {
    let key = Ed25519SigningKey::from_seed(&[3u8; 32]);
    // The old form is bare base64: no algorithm tag.
    let old = header(&"A".repeat(88), &key);
    let text = node_signature_refusal(&old, &key.public_key());
    assert!(text.starts_with("signature_malformed:"), "{text}");
    assert!(text.contains("set the node up again"), "{text}");
}

#[test]
fn a_tagged_signature_that_does_not_verify_keeps_its_own_code_and_no_set_up_advice() {
    let key = Ed25519SigningKey::from_seed(&[3u8; 32]);
    let other = Ed25519SigningKey::from_seed(&[4u8; 32]);
    let field = lillux::signature::envelope::sign_field(
        &other,
        lillux::signature::envelope::LineDomain::Item,
        "2026-12-24T00:00:00Z",
        &"ab".repeat(32),
        &lillux::signature::compute_fingerprint(&key.public_key()),
    );
    let text = node_signature_refusal(&header(&field, &key), &key.public_key());
    assert!(text.starts_with("signature_invalid:"), "{text}");
    assert!(!text.contains("set the node up again"), "{text}");
}
