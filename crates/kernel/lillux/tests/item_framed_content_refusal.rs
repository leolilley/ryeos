// The item signer signs the plain digest of the item content. A signing
// domain signs the digest of `"<DOMAIN>\n" + body`, so an item whose content is
// such a framed message would sign as a message of that domain. The signer
// refuses it.

use lillux::crypto::Ed25519SigningKey;
use lillux::signature::domains::SIGNING_DOMAINS;
use lillux::signature::{
    Domain, ItemContentFramed, refuse_framed_item_content, sign_content, sign_content_at,
    sign_content_bounded, try_sign_content_at_with_options, try_sign_content_with_options,
};

const AT: &str = "2026-01-01T00:00:00Z";

fn key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[7u8; 32])
}

#[test]
fn every_domain_framed_message_is_refused_as_item_content() {
    assert!(!SIGNING_DOMAINS.is_empty());
    for &domain in SIGNING_DOMAINS {
        for content in [
            format!("{domain}\nbody: 1\n"),
            format!("{domain}\n"),
            domain.to_string(),
        ] {
            let refused = try_sign_content_at_with_options(
                &content,
                Domain::Item,
                &key(),
                "#",
                None,
                AT,
                false,
            )
            .unwrap_err();
            assert_eq!(refused, ItemContentFramed { domain });
            assert_eq!(refused.code(), "item_content_is_framed_message");
            assert_eq!(
                try_sign_content_with_options(&content, Domain::Item, &key(), "#", None, false)
                    .unwrap_err(),
                refused
            );
            assert_eq!(
                sign_content_bounded(&content, Domain::Item, &key(), "#", None, 1 << 20)
                    .unwrap_err(),
                "item_content_is_framed_message"
            );
            assert!(refuse_framed_item_content(&content).is_err());
        }
    }
}

#[test]
fn a_framed_message_after_a_shebang_envelope_is_checked_as_signed() {
    // The signed bytes are the shebang line then the rest, so a domain cannot
    // hide behind the envelope placement: the checked text is the signed text.
    let framed = "ryeos-endorsement-v2\nbody\n";
    assert!(
        try_sign_content_at_with_options(framed, Domain::Item, &key(), "#", None, AT, true)
            .is_err()
    );
}

#[test]
fn ordinary_item_content_still_signs() {
    for &domain in SIGNING_DOMAINS {
        for content in [
            "name: example\nversion: 1\n".to_string(),
            "# Title\n\nSome markdown.\n".to_string(),
            format!("name: example\nnote: {domain}\n"),
            format!("first line\n{domain}\nbody\n"),
            format!("{domain}x\nbody\n"),
            format!("prefix {domain}\nbody\n"),
            format!("{domain} \nbody\n"),
        ] {
            let signed = try_sign_content_at_with_options(
                &content,
                Domain::Item,
                &key(),
                "#",
                None,
                AT,
                false,
            )
            .unwrap_or_else(|refused| panic!("{content:?}: {refused}"));
            assert!(signed.ends_with(&content));
            assert_eq!(
                signed,
                sign_content_at(&content, Domain::Item, &key(), "#", None, AT)
            );
            assert!(
                sign_content_bounded(&content, Domain::Item, &key(), "#", None, 1 << 20).is_ok()
            );
            assert!(sign_content(&content, Domain::Item, &key(), "#", None).ends_with(&content));
        }
    }
}

#[test]
fn the_domain_list_has_no_duplicates() {
    let mut seen = std::collections::BTreeSet::new();
    for &domain in SIGNING_DOMAINS {
        assert!(seen.insert(domain), "duplicate signing domain {domain}");
    }
}

#[test]
#[should_panic(expected = "item_content_is_framed_message")]
fn the_infallible_signer_panics_rather_than_sign_a_framed_message() {
    let _ = sign_content("ryeos-request-v1\nPOST\n", Domain::Item, &key(), "#", None);
}

#[test]
#[should_panic(expected = "item_content_is_framed_message")]
fn the_infallible_dated_signer_panics_rather_than_sign_a_framed_message() {
    let _ = sign_content_at(
        "ryeos-endorsement-v2\nbody",
        Domain::Item,
        &key(),
        "#",
        None,
        AT,
    );
}
