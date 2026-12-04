use super::*;
use crate::crypto::key::VerifyError;
use crate::signature::{content_hash, sign_content_at};
use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};

const SEED: [u8; 32] = [42u8; 32];
const AT: &str = "2026-01-01T00:00:00Z";
const BODY: &str = "golden body\n";
const FP: &str = "b600306cfa76723fdec395e53a9b3d9fdb78b1e2d7a23c32fcbcd2dc6d0c4092";
const HASH: &str = "00dfb2400a25348356dd2b948577f75fd3b9e77535864ba636f02699fcb6a6ed";
const PAYLOAD_DIGEST: &str = "26e340b449eb3bbd859e1690313834832e27f2683c82d731d028920d20b30c1b";
const SIG: &str =
    "sq2Pa8iKDP88EL5Q27I+1ECFVvczs/CmuLRgIE/P0VYGDWEsW3mU7cGb4JAzduFcq0DIaRghUoJConsuk+HEDw==";

fn key() -> SigningKey {
    SigningKey::from_bytes(&SEED)
}

fn public() -> PublicKey {
    PublicKey::from_ed25519(key().verifying_key()).unwrap()
}

fn signed(domain: Domain) -> (String, SignatureHeaderV2) {
    let line = sign_content_v2_at(BODY, domain, &key(), "#", None, AT).unwrap();
    let header = parse_signature_line_v2(line.lines().next().unwrap(), "#", None).unwrap();
    (line, header)
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[test]
fn golden_vector_matches_independent_ed25519() {
    // Vectors computed with python3 `cryptography` (Ed25519 is deterministic).
    let fingerprint = Fingerprint::parse(FP).unwrap();
    let payload = signed_payload_v2(Domain::Item, AT, HASH, &fingerprint, KeyAlgorithm::Ed25519);
    assert_eq!(
        payload,
        format!("ryeos-signed-v2\nitem\n{AT}\n{HASH}\nsha256:{FP}\ned25519").into_bytes()
    );
    assert_eq!(crate::cas::sha256_hex(&payload), PAYLOAD_DIGEST);
    assert_eq!(public().fingerprint(), fingerprint);
    assert_eq!(content_hash(BODY), HASH);
    let line = sign_content_v2_at(BODY, Domain::Item, &key(), "#", None, AT).unwrap();
    assert_eq!(
        line,
        format!("# ryeos:signed:v2:{AT}:{HASH}:ed25519:{SIG}:sha256:{FP}\n{BODY}")
    );
}

#[test]
fn domain_strings_are_stable_and_distinct() {
    let expected = [
        "item",
        "bundle-manifest",
        "trust-document",
        "node-policy",
        "authorized-key-grant",
        "release-record",
        "publication-index",
        "runtime-snapshot",
        "evidence",
        "owner-head-statement",
        "export-head-attestation",
    ];
    let actual: Vec<&str> = Domain::ALL.iter().map(|d| d.as_str()).collect();
    assert_eq!(actual, expected);
}

#[test]
fn round_trip_validates_under_the_signing_domain() {
    let (line, header) = signed(Domain::Item);
    assert_eq!(header.signed_at, AT);
    assert_eq!(header.signature.algorithm, KeyAlgorithm::Ed25519);
    let (body, parsed) = strip_canonical_signature_v2(&line, "#", None, false).unwrap();
    assert_eq!(body, BODY);
    assert_eq!(parsed.unwrap(), header);
    assert!(is_valid_signature_v2_for(
        Domain::Item,
        &header,
        &body,
        &public()
    ));
    let fingerprint = Fingerprint::parse(FP).unwrap();
    assert!(is_valid_signature_v2_with_lookup(
        Domain::Item,
        &header,
        BODY,
        |fp| (*fp == fingerprint).then(public)
    ));
    assert!(!is_valid_signature_v2_with_lookup(
        Domain::Item,
        &header,
        BODY,
        |_| None
    ));
}

#[test]
fn an_edited_field_fails_verification() {
    let (_, header) = signed(Domain::Item);
    let key = public();
    assert!(is_valid_signature_v2_for(Domain::Item, &header, BODY, &key));

    let mut edited = header.clone();
    edited.signed_at = "2026-01-02T00:00:00Z".into();
    assert!(!is_valid_signature_v2_for(
        Domain::Item,
        &edited,
        BODY,
        &key
    ));

    let mut edited = header.clone();
    edited.content_hash = content_hash("other\n");
    assert!(!is_valid_signature_v2_for(
        Domain::Item,
        &edited,
        "other\n",
        &key
    ));
    assert!(!is_valid_signature_v2_for(
        Domain::Item,
        &edited,
        BODY,
        &key
    ));

    let mut edited = header.clone();
    edited.signer_fingerprint = Fingerprint::parse(&"0".repeat(64)).unwrap();
    assert!(!is_valid_signature_v2_for(
        Domain::Item,
        &edited,
        BODY,
        &key
    ));
    // The signature itself rejects a changed fingerprint even when the key
    // check is bypassed.
    assert_eq!(
        verify_signature_v2(Domain::Item, &edited, &key),
        Err(VerifyError::Invalid)
    );

    assert!(!is_valid_signature_v2_for(
        Domain::Evidence,
        &header,
        BODY,
        &key
    ));
    assert!(!is_valid_signature_v2_for(
        Domain::Item,
        &header,
        "edited\n",
        &key
    ));
}

#[test]
fn a_signature_never_verifies_under_another_domain() {
    let key = public();
    for signed_under in Domain::ALL {
        let (_, header) = signed(signed_under);
        for verified_under in Domain::ALL {
            let ok = is_valid_signature_v2_for(verified_under, &header, BODY, &key);
            assert_eq!(
                ok,
                signed_under == verified_under,
                "signed under {signed_under:?}, verified under {verified_under:?}"
            );
        }
    }
}

#[test]
fn a_v1_line_is_refused_with_a_typed_error() {
    let v1 = sign_content_at("body\n", &key(), "#", None, AT);
    let err = parse_signature_line_v2(v1.lines().next().unwrap(), "#", None).unwrap_err();
    assert_eq!(err, SignatureEnvelopeError::V1);
    assert_eq!(err.code(), "signature_envelope_v1");
    assert_eq!(err.to_string(), SIGNATURE_ENVELOPE_V1_MESSAGE);
    let err = strip_canonical_signature_v2(&v1, "#", None, false).unwrap_err();
    assert_eq!(err, SignatureEnvelopeError::V1);
}

#[test]
fn an_unknown_algorithm_is_a_typed_refusal_at_parse() {
    let line = format!("# ryeos:signed:v2:{AT}:{HASH}:rsa4096:{SIG}:sha256:{FP}");
    let err = parse_signature_line_v2(&line, "#", None).unwrap_err();
    assert_eq!(
        err,
        SignatureEnvelopeError::AlgorithmUnknown {
            tag: "rsa4096".into()
        }
    );
    assert_eq!(err.code(), "signature_algorithm_unknown");
}

#[test]
fn malformed_lines_are_refused() {
    for line in [
        // bare fingerprint (no sha256 tag)
        format!("# ryeos:signed:v2:{AT}:{HASH}:ed25519:{SIG}:{FP}"),
        // the old four-field shape
        format!("# ryeos:signed:v2:{AT}:{HASH}:{SIG}:{FP}"),
        // fingerprint too short
        format!("# ryeos:signed:v2:{AT}:{HASH}:ed25519:{SIG}:sha256:abcd"),
        // signature is not base64
        format!("# ryeos:signed:v2:{AT}:{HASH}:ed25519:!!!:sha256:{FP}"),
        // an empty field
        format!("# ryeos:signed:v2:{AT}::ed25519:{SIG}:sha256:{FP}"),
    ] {
        assert_eq!(
            parse_signature_line_v2(&line, "#", None),
            Err(SignatureEnvelopeError::Malformed),
            "{line}"
        );
    }
}

#[test]
fn the_algorithm_tag_is_bound_under_the_signature_and_must_equal_the_key() {
    let (_, header) = signed(Domain::Item);
    // Retag an Ed25519 signature as p256: the payload changes (so it no
    // longer verifies) and the key's algorithm differs from the tag.
    let mut retagged = header.clone();
    retagged.signature.algorithm = KeyAlgorithm::P256;
    assert_eq!(
        verify_signature_v2(Domain::Item, &retagged, &public()),
        Err(VerifyError::AlgorithmMismatch {
            key: KeyAlgorithm::Ed25519,
            signature: KeyAlgorithm::P256
        })
    );
    assert!(!is_valid_signature_v2_for(
        Domain::Item,
        &retagged,
        BODY,
        &public()
    ));
}

#[test]
fn a_p256_line_verifies_by_its_key_without_assuming_a_length() {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let p256 = PublicKey::from_raw(KeyAlgorithm::P256, pair.public_key().as_ref()).unwrap();
    let fingerprint = p256.fingerprint();
    let payload = signed_payload_v2(Domain::Item, AT, HASH, &fingerprint, KeyAlgorithm::P256);
    let mut signature = pair.sign(&rng, &payload).unwrap().as_ref().to_vec();
    // ring emits low or high S; this path admits only low S, so sign again
    // until the key path accepts it.
    while p256
        .verify(
            &payload,
            &crate::crypto::KeySignature::from_bytes(&signature).unwrap(),
        )
        .is_err()
    {
        signature = pair.sign(&rng, &payload).unwrap().as_ref().to_vec();
    }
    let line = format!(
        "# ryeos:signed:v2:{AT}:{HASH}:p256:{}:sha256:{fingerprint}",
        b64(&signature)
    );
    let header = parse_signature_line_v2(&line, "#", None).unwrap();
    assert_eq!(header.signature.algorithm, KeyAlgorithm::P256);
    assert_eq!(header.signer_fingerprint, fingerprint);
    assert!(verify_signature_v2(Domain::Item, &header, &p256).is_ok());
    // An Ed25519 key never verifies it, and an Ed25519 signature never
    // verifies under a p256 key.
    assert!(verify_signature_v2(Domain::Item, &header, &public()).is_err());
    let (_, ed_header) = signed(Domain::Item);
    assert!(verify_signature_v2(Domain::Item, &ed_header, &p256).is_err());
}

#[test]
fn a_signature_of_the_wrong_length_for_its_key_is_refused() {
    let (_, header) = signed(Domain::Item);
    let mut short = header.clone();
    short.signature.signature =
        crate::crypto::KeySignature::from_bytes(&header.signature.signature.as_bytes()[..63])
            .unwrap();
    assert!(matches!(
        verify_signature_v2(Domain::Item, &short, &public()),
        Err(VerifyError::Malformed { .. })
    ));
}

#[test]
fn round_trips_in_every_envelope() {
    for (prefix, suffix, body) in [
        ("#", None, "plain\nbody\n"),
        ("//", None, "fn main() {}\n"),
        ("<!--", Some("-->"), "<p>html</p>\r\n"),
        ("/*", Some("*/"), "a { b: c }\n"),
    ] {
        for domain in Domain::ALL {
            let line = sign_content_v2_at(body, domain, &key(), prefix, suffix, AT).unwrap();
            let (stripped, header) =
                strip_canonical_signature_v2(&line, prefix, suffix, false).unwrap();
            assert_eq!(stripped, body);
            assert!(is_valid_signature_v2_for(
                domain,
                &header.unwrap(),
                &stripped,
                &public()
            ));
        }
    }
}

#[test]
fn shebang_placement_round_trips() {
    let body = "#!/bin/sh\necho hi\n";
    let line =
        sign_content_v2_at_with_options(body, Domain::Item, &key(), "#", None, AT, true).unwrap();
    assert!(line.starts_with("#!/bin/sh\n# ryeos:signed:v2:"));
    let (stripped, header) = strip_canonical_signature_v2(&line, "#", None, true).unwrap();
    assert_eq!(stripped, body);
    assert!(is_valid_signature_v2_for(
        Domain::Item,
        &header.unwrap(),
        &stripped,
        &public()
    ));
    assert_eq!(
        strip_canonical_signature_v2(&line, "#", None, false).unwrap_err(),
        SignatureEnvelopeError::OutOfPosition
    );
}

#[test]
fn a_second_signature_line_is_out_of_position() {
    let (line, _) = signed(Domain::Item);
    let doubled = format!("{}\n{line}", line.lines().next().unwrap());
    assert_eq!(
        strip_canonical_signature_v2(&doubled, "#", None, false).unwrap_err(),
        SignatureEnvelopeError::OutOfPosition
    );
}

#[test]
fn tagged_fingerprints_round_trip_and_bare_hex_is_refused() {
    let fingerprint = public().fingerprint();
    let tagged = tagged_fingerprint(&fingerprint);
    assert_eq!(tagged, format!("sha256:{FP}"));
    assert_eq!(parse_tagged_fingerprint(&tagged), Some(fingerprint));
    assert_eq!(parse_tagged_fingerprint(FP), None);
    assert_eq!(parse_tagged_fingerprint("sha256:abc"), None);
    assert_eq!(parse_tagged_fingerprint(&format!("sha512:{FP}")), None);
}

#[test]
fn witness_signs_and_verifies_and_an_edited_field_fails() {
    let digest = "ab".repeat(32);
    let at = "2026-01-02T03:04:05Z";
    let line = sign_witness_v2(&digest, at, 7, &key(), "#", None).unwrap();
    // Golden vector computed with python3 `cryptography`.
    assert_eq!(
        line,
        format!(
            "# ryeos:witness:v2:{at}:7:{digest}:ed25519:pX5YCCdkx7p5VbrSTfMH54ZCU7jOEvf0w7ilBFYmLQetXn0JZWBqHWUaFS9Fjvdg7R9XFuWq0zmIF/cN4aaQAA==:sha256:{FP}"
        )
    );
    let fingerprint = Fingerprint::parse(FP).unwrap();
    assert_eq!(
        crate::cas::sha256_hex(&witness_payload_v2(
            &digest,
            at,
            7,
            &fingerprint,
            KeyAlgorithm::Ed25519
        )),
        "125f7b3d182ac7e03751f24462f65294ed902ee2f5c7451bae54ecbda1c836c5"
    );
    let header = parse_witness_line_v2(&line, "#", None).unwrap();
    assert_eq!(header.witness_seq, 7);
    let node = public();
    assert!(verify_witness_v2(&header, &node));

    let mut edited = header.clone();
    edited.witnessed_at = "2026-01-02T03:04:06Z".into();
    assert!(!verify_witness_v2(&edited, &node));
    let mut edited = header.clone();
    edited.witness_seq = 8;
    assert!(!verify_witness_v2(&edited, &node));
    let mut edited = header.clone();
    edited.envelope_digest = "cd".repeat(32);
    assert!(!verify_witness_v2(&edited, &node));
    let mut edited = header.clone();
    edited.node_fingerprint = Fingerprint::parse(&"0".repeat(64)).unwrap();
    assert!(!verify_witness_v2(&edited, &node));
    let mut edited = header.clone();
    edited.signature.algorithm = KeyAlgorithm::P256;
    assert!(!verify_witness_v2(&edited, &node));
    let other =
        PublicKey::from_ed25519(SigningKey::from_bytes(&[43u8; 32]).verifying_key()).unwrap();
    assert!(!verify_witness_v2(&header, &other));

    let html = sign_witness_v2(&digest, at, 7, &key(), "<!--", Some("-->")).unwrap();
    let parsed = parse_witness_line_v2(&html, "<!--", Some("-->")).unwrap();
    assert_eq!(parsed, header);
}
