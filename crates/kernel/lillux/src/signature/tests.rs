use super::*;

#[test]
fn leading_verification_borrows_exact_body_and_refuses_embedded_envelopes() {
    let key = Ed25519SigningKey::from_seed(&[42u8; 32]);
    for body in ["{\"text\":\"é\"}", "first\r\nsecond\r\n"] {
        let signed = sign_content(body, Domain::Item, &key, "#", None);
        let borrowed =
            verified_leading_body(&signed, Domain::Item, "#", None, &key.public_key()).unwrap();
        assert_eq!(borrowed, body);
        assert_eq!(
            borrowed.as_ptr(),
            signed[signed.find('\n').unwrap() + 1..].as_ptr()
        );
    }
    // Even an authentically signed body cannot move another envelope into
    // body content. Preserve canonical resolution's refusal, not stripping.
    let embedded = sign_content(
        "text\n# ryeos:signed malformed\n",
        Domain::Item,
        &key,
        "#",
        None,
    );
    assert!(verified_leading_body(&embedded, Domain::Item, "#", None, &key.public_key()).is_err());
    let valid = sign_content("payload", Domain::Item, &key, "#", None);
    let other = Ed25519SigningKey::from_seed(&[43u8; 32]);
    assert!(verified_leading_body(&valid, Domain::Item, "#", None, &other.public_key()).is_err());
    assert!(
        verified_leading_body(&valid, Domain::NodePolicy, "#", None, &key.public_key()).is_err()
    );
}

#[test]
fn bounded_signature_preserves_verified_envelopes_at_exact_limit() {
    let key = Ed25519SigningKey::from_seed(&[42u8; 32]);
    for (body, prefix, suffix) in [
        ("{\"claim\":\"é\"}", "#", None),
        ("line one\r\nline two\r\n", "<!--", Some("-->")),
    ] {
        let ordinary = sign_content(body, Domain::Item, &key, prefix, suffix);
        let signed =
            sign_content_bounded(body, Domain::Item, &key, prefix, suffix, ordinary.len()).unwrap();
        assert_eq!(signed.len(), ordinary.len());
        let (decoded, header) = strip_canonical_signature(&signed, prefix, suffix, false).unwrap();
        let header = header.unwrap();
        assert_eq!(decoded, body);
        assert!(is_valid_signature_for(
            Domain::Item,
            &header,
            &decoded,
            &key.public_key()
        ));
        assert!(
            sign_content_bounded(body, Domain::Item, &key, prefix, suffix, ordinary.len() - 1)
                .is_err()
        );
    }
}

#[test]
fn sign_and_parse_round_trip() {
    let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
    let body = "print('hello')\n";
    let signed = sign_content(body, Domain::Item, &sk, "#", None);
    let first_line = signed.lines().next().unwrap();
    let header = parse_signature_line(first_line, "#", None).unwrap();
    assert_eq!(header.content_hash, content_hash(body));
    assert_eq!(header.signer_fingerprint, sk.fingerprint());
}

#[test]
fn sign_with_html_envelope() {
    let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
    let body = "# Hello\n";
    let signed = sign_content(body, Domain::Item, &sk, "<!--", Some("-->"));
    let first_line = signed.lines().next().unwrap();
    assert!(first_line.starts_with("<!-- ryeos:signed:"));
    assert!(first_line.ends_with("-->"));
    let header = parse_signature_line(first_line, "<!--", Some("-->")).unwrap();
    assert_eq!(header.content_hash, content_hash(body));
}

#[test]
fn sign_with_shebang_keeps_shebang_first() {
    let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
    let body = "#!/usr/bin/env python3\n# ryeos-tool:\n#   category: example\n";
    let signed = sign_content_at_with_options(
        body,
        Domain::Item,
        &sk,
        "#",
        None,
        "2026-01-01T00:00:00Z",
        true,
    );
    let mut lines = signed.lines();
    assert_eq!(lines.next().unwrap(), "#!/usr/bin/env python3");
    let sig_line = lines.next().unwrap();
    assert!(sig_line.starts_with("# ryeos:signed:"));
    assert_eq!(lines.next().unwrap(), "# ryeos-tool:");

    let header = parse_signature_line(sig_line, "#", None).unwrap();
    assert_eq!(header.content_hash, content_hash(body));
    assert_eq!(
        content_hash_after_signature(&signed, "#", None, true).unwrap(),
        content_hash(body)
    );
}

#[test]
fn a_shebang_edited_after_signing_changes_the_signed_hash() {
    let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
    let body = "#!/usr/bin/env python3\nprint('hello')\n";
    let signed = sign_content_at_with_options(
        body,
        Domain::Item,
        &sk,
        "#",
        None,
        "2026-01-01T00:00:00Z",
        true,
    );
    let header = parse_signature_line(signed.lines().nth(1).unwrap(), "#", None).unwrap();
    let edited = signed.replacen("#!/usr/bin/env python3", "#!/bin/sh", 1);
    assert_ne!(
        content_hash_after_signature(&edited, "#", None, true).unwrap(),
        header.content_hash
    );
}

#[test]
fn sign_without_after_shebang_keeps_existing_first_line_behavior() {
    let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
    let body = "#!/usr/bin/env python3\nprint('hello')\n";
    let signed = sign_content_at_with_options(
        body,
        Domain::Item,
        &sk,
        "#",
        None,
        "2026-01-01T00:00:00Z",
        false,
    );
    let mut lines = signed.lines();
    assert!(lines.next().unwrap().starts_with("# ryeos:signed:"));
    assert_eq!(lines.next().unwrap(), "#!/usr/bin/env python3");
}

#[test]
fn strip_signature_lines_removes_signed_lines() {
    let content = "# ryeos:signed:2026-04-10T00:00:00Z:abc:ed25519:sig:fp\nprint('hello')\n";
    assert_eq!(strip_signature_lines(content), "print('hello')\n");
}

#[test]
fn strip_signature_lines_with_envelope_removes_malformed_placeholder() {
    let content = "# ryeos:signed placeholder\nname: hello\n";

    assert_eq!(
        strip_signature_lines_with_envelope(content, "#", None),
        "name: hello\n"
    );
}

#[test]
fn strip_signature_lines_with_envelope_removes_html_placeholder_without_suffix() {
    let content = "<!-- ryeos:signed placeholder\n```yaml\nname: hello\n```\nBody\n";

    assert_eq!(
        strip_signature_lines_with_envelope(content, "<!--", Some("-->")),
        "```yaml\nname: hello\n```\nBody\n"
    );
}

#[test]
fn canonical_strip_preserves_the_exact_body_used_by_resolution() {
    let sk = Ed25519SigningKey::from_seed(&[7_u8; 32]);
    let crlf = "name: fixture\r\nvalue: one\r\n";
    let signed = sign_content_at(crlf, Domain::Item, &sk, "#", None, "2026-01-01T00:00:00Z");
    let (body, header) = strip_canonical_signature(&signed, "#", None, false).unwrap();
    assert_eq!(body, crlf);
    assert_eq!(header.unwrap().content_hash, content_hash(crlf));
    assert!(signed.starts_with("# ryeos:signed:"));
    assert!(signed.contains("\r\nname: fixture\r\n"));
}

#[test]
fn canonical_strip_refuses_signature_shaped_body_content() {
    let later = "name: fixture\n# ryeos:signed:2026-01-01T00:00:00Z:abc:ed25519:sig:fp\n";
    assert!(strip_canonical_signature(later, "#", None, false).is_err());

    let malformed = "# ryeos:signed placeholder\nname: fixture\n";
    assert!(strip_canonical_signature(malformed, "#", None, false).is_err());
}

#[test]
fn canonical_strip_accepts_only_the_post_shebang_position() {
    let sk = Ed25519SigningKey::from_seed(&[9_u8; 32]);
    let body = "#!/usr/bin/env python3\nprint('ok')\n";
    let signed = sign_content_at_with_options(
        body,
        Domain::Item,
        &sk,
        "#",
        None,
        "2026-01-01T00:00:00Z",
        true,
    );
    let (stripped, header) = strip_canonical_signature(&signed, "#", None, true).unwrap();
    assert_eq!(stripped, body);
    assert!(header.is_some());
}

#[test]
fn content_hash_after_signature_finds_content() {
    let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
    let body = "body content\n";
    let signed = sign_content(body, Domain::Item, &sk, "#", None);
    let hash = content_hash_after_signature(&signed, "#", None, false).unwrap();
    assert_eq!(hash, content_hash(body));
}

#[test]
fn content_hash_after_signature_with_html_envelope() {
    let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
    let body = "markdown content\n";
    let signed = sign_content(body, Domain::Item, &sk, "<!--", Some("-->"));
    let hash = content_hash_after_signature(&signed, "<!--", Some("-->"), false).unwrap();
    assert_eq!(hash, content_hash(body));
}

#[test]
fn content_hash_after_signature_returns_none_when_absent() {
    assert!(content_hash_after_signature("no sig here", "#", None, false).is_none());
}

#[test]
fn content_hash_after_signature_with_shebang() {
    let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
    let body = "actual content\n";
    let shebang = "#!/usr/bin/env python3\n";
    let sig_line = {
        let hash = content_hash(body);
        let fp = sk.fingerprint().to_hex();
        format!("# ryeos:signed:2026-04-10T00:00:00Z:{hash}:ed25519:AAAA:{fp}")
    };
    let content = format!("{shebang}{sig_line}\n{body}");
    let hash = content_hash_after_signature(&content, "#", None, true).unwrap();
    assert_eq!(hash, content_hash(&format!("{shebang}{body}")));
}

#[test]
fn content_hash_after_signature_rejects_line_two_without_shebang() {
    let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
    let body = "actual content\n";
    let sig_line = {
        let hash = content_hash(body);
        let fp = sk.fingerprint().to_hex();
        format!("# ryeos:signed:2026-04-10T00:00:00Z:{hash}:ed25519:AAAA:{fp}")
    };
    let content = format!("not a shebang\n{sig_line}\n{body}");

    assert!(content_hash_after_signature(&content, "#", None, true).is_none());
}

#[test]
fn strip_signature_lines_preserves_normal_lines() {
    let content = "# normal comment\ncode here\n";
    assert_eq!(strip_signature_lines(content), content);
}
