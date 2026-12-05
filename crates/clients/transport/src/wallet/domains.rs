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

use super::{WALLET_DOMAIN_UNKNOWN, WalletRefusal};

/// How a domain turns a payload into the bytes that are signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// `"<domain>\n" ++ payload`.
    Prefixed,
    /// The lowercase hex SHA-256 of `"<domain>\n" ++ payload`, as text.
    DigestOfPrefixed,
}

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
/// A principal-record event. The id is Lillux's, the one the engine uses to
/// build the event digest, so the two cannot drift.
pub const PRINCIPAL_EVENT_DOMAIN: &str = lillux::signature::domains::PRINCIPAL_EVENT_DOMAIN;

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
    (PRINCIPAL_EVENT_DOMAIN, Framing::DigestOfPrefixed),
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
    fn a_principal_event_signature_covers_the_event_digest_text() {
        // The event digest is the SHA-256 of "<domain>\n" + body, and the
        // signature covers that hex text: exactly the digest framing.
        let body = br#"{"seq":1}"#;
        let digest =
            lillux::sha256_hex(format!("{PRINCIPAL_EVENT_DOMAIN}\n{{\"seq\":1}}").as_bytes());
        assert_eq!(
            framing_of(PRINCIPAL_EVENT_DOMAIN),
            Some(Framing::DigestOfPrefixed)
        );
        assert_eq!(
            frame(PRINCIPAL_EVENT_DOMAIN, body).unwrap(),
            digest.into_bytes()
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
        assert!(requires_step_up(PRINCIPAL_EVENT_DOMAIN));
        assert!(!NOT_STEP_UP.contains(&PRINCIPAL_EVENT_DOMAIN));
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
    fn every_domain_has_its_own_prefix_and_none_signs_a_bare_caller_supplied_digest() {
        let hex = lillux::sha256_hex(b"caller supplied");
        let mut prefixes = Vec::new();
        for (domain, framing) in SIGNING_DOMAINS {
            let prefix = format!("{domain}\n");
            let prefixed = prefixed(domain, hex.as_bytes());
            assert!(prefixed.starts_with(prefix.as_bytes()), "{domain}");
            let signed = frame(domain, hex.as_bytes()).unwrap();
            // A caller-supplied 64-hex payload is never signed as it is.
            assert_ne!(signed, hex.as_bytes(), "{domain}");
            match framing {
                Framing::Prefixed => assert_eq!(signed, prefixed, "{domain}"),
                Framing::DigestOfPrefixed => {
                    assert_eq!(
                        signed,
                        lillux::sha256_hex(&prefixed).into_bytes(),
                        "{domain}"
                    );
                }
            }
            prefixes.push(prefix);
        }
        for (index, prefix) in prefixes.iter().enumerate() {
            for (other_index, other) in prefixes.iter().enumerate() {
                if index != other_index {
                    assert!(!other.starts_with(prefix.as_str()), "{prefix} / {other}");
                }
            }
        }
    }
}
