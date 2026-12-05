//! The signing domains the wallet signs under, how each frames a payload into
//! the bytes that are signed, and which need the password again.
//!
//! The wallet never signs caller-chosen bytes. A caller names a domain and
//! hands over a payload; the signer (the agent, or this process when there is
//! no agent) builds the signed bytes from the two by the domain's framing.
//! A domain this table does not know is refused.
//!
//! Step-up: a domain needs the password again even while the wallet is
//! unlocked unless it is listed in [`NOT_STEP_UP`]. The list is closed and
//! small on purpose: a domain added to [`SIGNING_DOMAINS`] and left off it is
//! step-up.

use super::{AGENT_ITEM_PAYLOAD_MALFORMED, WALLET_DOMAIN_UNKNOWN, WalletRefusal};

/// How a domain turns a payload into the bytes that are signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// `"<domain>\n" ++ payload`.
    Prefixed,
    /// The lowercase hex SHA-256 of `"<domain>\n" ++ payload`, as text.
    DigestOfPrefixed,
    /// The payload must be exactly 64 lowercase hex characters and is signed
    /// as that text, byte for byte: this is what an item's signature envelope
    /// signs today (the content hash), with no prefix. Anything else is
    /// refused `agent_item_payload_malformed`, never signed.
    ContentDigest,
}

/// An item's content hash, signed exactly as the item envelope signs it.
pub const ITEM_DOMAIN: &str = "ryeos-item-content-v1";
/// Authenticated HTTP requests.
pub const HTTP_REQUEST_DOMAIN: &str = "ryeos-request-v1";
/// Offline-operation requests that change no authority.
pub const OFFLINE_OPERATION_DOMAIN: &str = "ryeos-offline-operation-request-v1";
/// Offline-operation requests that change authority.
pub const OFFLINE_OPERATION_AUTHORITY_DOMAIN: &str = "ryeos-offline-operation-authority-request-v1";
/// A key link, signed by each side.
pub const KEY_LINK_DOMAIN: &str = "ryeos-key-link-v1";
/// A remote delegation.
pub const REMOTE_DELEGATION_DOMAIN: &str = "ryeos-remote-delegation-v1";
/// An endorsement.
pub const ENDORSEMENT_DOMAIN: &str = "ryeos-endorsement-v2";
/// The operator's signature on a publication record.
pub const PUBLICATION_OPERATOR_DOMAIN: &str = "ryeos-publication-v1";
/// An admission claim.
pub const ADMISSION_CLAIM_DOMAIN: &str = "ryeos-admission-claim-v3";

/// Every domain the wallet signs under, and its framing.
pub const SIGNING_DOMAINS: &[(&str, Framing)] = &[
    (HTTP_REQUEST_DOMAIN, Framing::DigestOfPrefixed),
    (OFFLINE_OPERATION_DOMAIN, Framing::Prefixed),
    (OFFLINE_OPERATION_AUTHORITY_DOMAIN, Framing::Prefixed),
    (KEY_LINK_DOMAIN, Framing::DigestOfPrefixed),
    (REMOTE_DELEGATION_DOMAIN, Framing::DigestOfPrefixed),
    (ENDORSEMENT_DOMAIN, Framing::DigestOfPrefixed),
    (PUBLICATION_OPERATOR_DOMAIN, Framing::Prefixed),
    (ADMISSION_CLAIM_DOMAIN, Framing::DigestOfPrefixed),
    (ITEM_DOMAIN, Framing::ContentDigest),
];

/// The domains whose framed message is itself a lowercase hex digest (the
/// digest of the prefixed body), as their formats were before the wallet. A
/// message of that shape is also what [`ITEM_DOMAIN`] signs, so these are the
/// known exceptions to "no framed message is ever 64 lowercase hex"; a new
/// domain with that shape fails the test that pins the list.
pub const DIGEST_FRAMED_DOMAINS: &[&str] = &[
    HTTP_REQUEST_DOMAIN,
    KEY_LINK_DOMAIN,
    REMOTE_DELEGATION_DOMAIN,
    ENDORSEMENT_DOMAIN,
    ADMISSION_CLAIM_DOMAIN,
];

/// The domains that do not need the password again while the wallet is
/// unlocked: routine requests that change no authority. Everything else in
/// [`SIGNING_DOMAINS`], and any domain not yet classified, is step-up.
pub const NOT_STEP_UP: &[&str] = &[HTTP_REQUEST_DOMAIN, OFFLINE_OPERATION_DOMAIN];

/// The framing of `domain`, or `None` when the wallet does not sign under it.
pub fn framing_of(domain: &str) -> Option<Framing> {
    SIGNING_DOMAINS
        .iter()
        .find(|(id, _)| *id == domain)
        .map(|(_, framing)| *framing)
}

/// Whether signing under `domain` needs the password again.
pub fn requires_step_up(domain: &str) -> bool {
    !NOT_STEP_UP.contains(&domain)
}

fn prefixed(domain: &str, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(domain.len() + 1 + payload.len());
    bytes.extend_from_slice(domain.as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(payload);
    bytes
}

fn is_hex_digest(payload: &[u8]) -> bool {
    payload.len() == 64
        && payload
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

/// Whether `payload` is exactly 64 lowercase hex characters.
pub fn is_content_hash(payload: &[u8]) -> bool {
    is_hex_digest(payload)
}

/// The bytes signed for `payload` under `domain`.
pub fn frame(domain: &str, payload: &[u8]) -> Result<Vec<u8>, WalletRefusal> {
    let Some(framing) = framing_of(domain) else {
        return Err(WalletRefusal::new(
            WALLET_DOMAIN_UNKNOWN,
            format!("`{domain}` is not a domain the wallet signs under"),
        ));
    };
    match framing {
        Framing::Prefixed => Ok(prefixed(domain, payload)),
        Framing::DigestOfPrefixed => {
            Ok(lillux::sha256_hex(&prefixed(domain, payload)).into_bytes())
        }
        Framing::ContentDigest => {
            if is_hex_digest(payload) {
                Ok(payload.to_vec())
            } else {
                Err(WalletRefusal::new(
                    AGENT_ITEM_PAYLOAD_MALFORMED,
                    format!(
                        "`{domain}` signs exactly 64 lowercase hex characters and nothing else"
                    ),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_agent_builds_the_prefix_and_an_unknown_domain_is_refused() {
        assert_eq!(
            frame(OFFLINE_OPERATION_DOMAIN, b"body").unwrap(),
            b"ryeos-offline-operation-request-v1\nbody"
        );
        assert_eq!(
            frame(KEY_LINK_DOMAIN, b"body").unwrap(),
            lillux::sha256_hex(b"ryeos-key-link-v1\nbody").into_bytes()
        );
        assert_eq!(
            frame("not-a-domain", b"body").unwrap_err().code(),
            WALLET_DOMAIN_UNKNOWN
        );
    }

    #[test]
    fn http_framing_matches_the_request_signing_vector() {
        let to_sign = ryeos_request_signing::string_to_sign(
            "post",
            "/execute",
            "d1",
            "1700000000",
            "n1",
            "fp:aud",
        );
        let payload = to_sign
            .strip_prefix("ryeos-request-v1\n")
            .unwrap()
            .as_bytes();
        let expected = ryeos_request_signing::content_hash(
            "post",
            "/execute",
            "d1",
            "1700000000",
            "n1",
            "fp:aud",
        );
        assert_eq!(
            frame(HTTP_REQUEST_DOMAIN, payload).unwrap(),
            expected.into_bytes()
        );
    }

    #[test]
    fn every_domain_is_step_up_unless_it_is_classified_otherwise() {
        for (domain, _) in SIGNING_DOMAINS {
            assert_eq!(
                requires_step_up(domain),
                !NOT_STEP_UP.contains(domain),
                "{domain}"
            );
        }
        assert!(requires_step_up("a-domain-nobody-classified"));
        assert!(requires_step_up(KEY_LINK_DOMAIN));
        assert!(requires_step_up(OFFLINE_OPERATION_AUTHORITY_DOMAIN));
        assert!(!requires_step_up(HTTP_REQUEST_DOMAIN));
    }

    #[test]
    fn every_classified_domain_is_a_known_domain_and_ids_are_unique() {
        for domain in NOT_STEP_UP {
            assert!(framing_of(domain).is_some(), "{domain}");
        }
        let mut ids: Vec<&str> = SIGNING_DOMAINS.iter().map(|(id, _)| *id).collect();
        ids.sort_unstable();
        let count = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), count);
    }

    #[test]
    fn the_item_domain_signs_exactly_the_content_hash_text_and_refuses_anything_else() {
        let digest = lillux::sha256_hex(b"item body");
        assert_eq!(
            frame(ITEM_DOMAIN, digest.as_bytes()).unwrap(),
            digest.as_bytes()
        );
        assert!(requires_step_up(ITEM_DOMAIN));
        for bad in [
            digest.to_uppercase(),
            format!("{digest}0"),
            digest[1..].to_owned(),
            format!("ryeos-item-content-v1\n{digest}"),
            String::new(),
        ] {
            assert_eq!(
                frame(ITEM_DOMAIN, bad.as_bytes()).unwrap_err().code(),
                AGENT_ITEM_PAYLOAD_MALFORMED,
                "{bad}"
            );
        }
    }

    #[test]
    fn no_framed_message_can_be_a_content_hash_except_the_pinned_digest_formats() {
        let payloads: [&[u8]; 3] = [b"", b"payload", &[b'a'; 64]];
        let mut digest_framed = Vec::new();
        for (domain, framing) in SIGNING_DOMAINS {
            if *framing == Framing::ContentDigest {
                continue;
            }
            for payload in payloads {
                let framed = frame(domain, payload).unwrap();
                if is_hex_digest(&framed) {
                    assert_eq!(*framing, Framing::DigestOfPrefixed, "{domain}");
                    digest_framed.push(*domain);
                } else {
                    assert!(framed.starts_with(b"ryeos"), "{domain}");
                }
            }
        }
        digest_framed.sort_unstable();
        digest_framed.dedup();
        let mut known = DIGEST_FRAMED_DOMAINS.to_vec();
        known.sort_unstable();
        assert_eq!(digest_framed, known);
    }

    #[test]
    fn a_content_digest_domain_signs_only_a_digest() {
        assert!(is_hex_digest(lillux::sha256_hex(b"x").as_bytes()));
        assert!(!is_hex_digest(b"not a digest"));
    }
}
