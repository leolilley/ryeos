//! The signing and key types give the same bytes as a second Ed25519
//! implementation, so a change to how Lillux wraps the library shows here.
//!
//! The vectors are RFC 8032 section 7.1 test 1 (seed, public key and the empty
//! message's signature), a signature over a fixed message, and the PKCS#8 and
//! SubjectPublicKeyInfo PEM texts of that seed; the signature and PEM values
//! come from OpenSSL through the Python `cryptography` package, not from the
//! library under test.

use lillux::crypto::{Ed25519SigningKey, PublicKey};

const SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
const PUBLIC_HEX: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const EMPTY_SIGNATURE_HEX: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
const MESSAGE: &[u8] = b"ryeos byte equality vector";
const MESSAGE_SIGNATURE_HEX: &str = "85cd5e5a95c27f9fe4c2c32345bf88cde858ff6d3fa370dc972683c324c7c0bb99866a73853ff4264cb3d1100153a72a61cb456041619e3382ea47f558c80f03";
/// Written by OpenSSL (PKCS#8 version 1, the seed only).
const OPENSSL_PEM: &str = include_str!("../fixtures/ed25519-rfc8032-test1.v1.pem");
/// Written by this crate today (PKCS#8 version 2, seed and public key).
const WRITTEN_PEM: &str = include_str!("../fixtures/ed25519-rfc8032-test1.v2.pem");
const PUBLIC_PEM: &str = include_str!("../fixtures/ed25519-rfc8032-test1.pub.pem");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn the_rfc_8032_seed_gives_the_published_public_key_and_signature() {
    let key = Ed25519SigningKey::from_seed(&SEED);
    let public = key.public_key();
    assert_eq!(hex(public.raw_bytes()), PUBLIC_HEX);
    let signature = key.sign(b"");
    assert_eq!(hex(signature.as_bytes()), EMPTY_SIGNATURE_HEX);
    public
        .verify(b"", &signature)
        .expect("the RFC signature verifies");
}

#[test]
fn a_fixed_seed_signs_a_fixed_message_to_the_same_bytes_as_before() {
    let key = Ed25519SigningKey::from_seed(&SEED);
    let signature = key.sign(MESSAGE);
    assert_eq!(hex(signature.as_bytes()), MESSAGE_SIGNATURE_HEX);
}

#[test]
fn a_pem_written_by_openssl_loads_to_the_same_key() {
    let key = Ed25519SigningKey::from_pkcs8_pem(OPENSSL_PEM).expect("the OpenSSL PEM loads");
    assert_eq!(hex(key.public_key().raw_bytes()), PUBLIC_HEX);
}

#[test]
fn a_pem_this_crate_wrote_loads_and_writes_back_byte_for_byte() {
    let key = Ed25519SigningKey::from_pkcs8_pem(WRITTEN_PEM).expect("the committed PEM loads");
    assert_eq!(hex(key.public_key().raw_bytes()), PUBLIC_HEX);
    let written = key.to_pkcs8_pem().expect("the key serializes");
    assert_eq!(written.trim_end(), WRITTEN_PEM.trim_end());
    // The seed's key written from the seed is the same text.
    let from_seed = Ed25519SigningKey::from_seed(&SEED)
        .to_pkcs8_pem()
        .expect("serializes");
    assert_eq!(from_seed.trim_end(), WRITTEN_PEM.trim_end());
}

#[test]
fn the_public_key_pem_loads_and_writes_back_unchanged() {
    let public = PublicKey::from_public_key_pem(PUBLIC_PEM).expect("the committed PEM loads");
    assert_eq!(hex(public.raw_bytes()), PUBLIC_HEX);
    let written = public
        .to_public_key_pem()
        .expect("an Ed25519 key has a PEM form");
    assert_eq!(written.trim_end(), PUBLIC_PEM.trim_end());
}
