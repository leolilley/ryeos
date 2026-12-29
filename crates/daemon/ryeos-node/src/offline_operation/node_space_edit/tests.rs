use super::line;

const BODY: &str = "capabilities: []\nexpiry_required: true\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n";

#[test]
fn a_signed_edit_line_splits_back_and_verifies_under_its_key() {
    let key = lillux::crypto::generate_signing_key();
    let text = line::sign(BODY, &key, "7-abc", "2026-12-22T00:00:00Z");
    assert!(text.starts_with("# ryeos:edit-signed:2026-12-22T00:00:00Z:7-abc:"));
    let (parsed, body) = line::split(&text).unwrap();
    assert_eq!(body, BODY);
    assert_eq!(parsed.time, "2026-12-22T00:00:00Z");
    assert_eq!(parsed.head, "7-abc");
    assert_eq!(parsed.content, line::content_digest(BODY));
    assert_eq!(
        parsed.fingerprint,
        lillux::signature::compute_fingerprint(&key.public_key())
    );
    parsed.verify(body, &key.public_key()).unwrap();
}

#[test]
fn an_edit_line_refuses_another_key_another_body_and_a_changed_field() {
    let key = lillux::crypto::generate_signing_key();
    let other = lillux::crypto::generate_signing_key();
    let text = line::sign(BODY, &key, "7-abc", "2026-12-22T00:00:00Z");
    let (parsed, body) = line::split(&text).unwrap();
    assert!(parsed.verify(body, &other.public_key()).is_err());
    assert!(
        parsed
            .verify("capabilities: [x]\n", &key.public_key())
            .is_err()
    );
    let mut moved = parsed.clone();
    moved.head = "8-abc".to_owned();
    assert!(moved.verify(body, &key.public_key()).is_err());
}

#[test]
fn a_file_whose_first_line_is_not_an_edit_line_does_not_split() {
    assert!(line::split(BODY).is_none());
    let key = lillux::crypto::generate_signing_key();
    let node_signed = lillux::signature::sign_content(BODY, &key, "#", None);
    assert!(line::split(&node_signed).is_none());
}

#[test]
fn a_sealing_edit_line_carries_its_own_mark_and_its_signature_covers_the_seal() {
    let key = lillux::crypto::generate_signing_key();
    let text = line::sign_with(BODY, &key, "7-abc", "2026-12-22T00:00:00Z", true);
    assert!(text.starts_with("# ryeos:edit-signed-seal:2026-12-22T00:00:00Z:7-abc:"));
    let (parsed, body) = line::split(&text).unwrap();
    assert!(parsed.seal);
    parsed.verify(body, &key.public_key()).unwrap();

    // The ask cannot be taken off a sealing line, nor put on a plain one.
    let mut unsealed = parsed.clone();
    unsealed.seal = false;
    assert!(unsealed.verify(body, &key.public_key()).is_err());
    let plain = line::sign(BODY, &key, "7-abc", "2026-12-22T00:00:00Z");
    let (mut sealed, body) = line::split(&plain).unwrap();
    assert!(!sealed.seal);
    sealed.seal = true;
    assert!(sealed.verify(body, &key.public_key()).is_err());
    let relabelled = plain.replacen(line::EDIT_MARK, line::SEALING_EDIT_MARK, 1);
    let (relabelled, body) = line::split(&relabelled).unwrap();
    assert!(relabelled.verify(body, &key.public_key()).is_err());
}
