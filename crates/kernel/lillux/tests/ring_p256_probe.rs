//! What the locked ring release does with ECDSA P-256, measured before the
//! one key-parse and verify path is built on it: fixed-length r||s verifies
//! with the default features, the key must be an uncompressed SEC1 point, and
//! a high-S signature is accepted by ring, so the caller refuses it itself.

use ring::rand::SystemRandom;
use ring::signature::{
    self, ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};

const MESSAGE: &[u8] = b"ring p256 probe message";

/// The P-256 group order n, big-endian.
const ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// floor(n / 2), big-endian: the largest canonical (low) S.
const HALF_ORDER: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

fn key_pair() -> (EcdsaKeyPair, SystemRandom) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .expect("generate a P-256 key");
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .expect("load the generated key");
    (pair, rng)
}

fn verify(public_key: &[u8], sig: &[u8]) -> bool {
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key)
        .verify(MESSAGE, sig)
        .is_ok()
}

/// n - s for a 32-byte big-endian s with 0 < s < n.
fn negate_s(s: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut d = ORDER[i] as i16 - s[i] as i16 - borrow;
        borrow = if d < 0 {
            d += 256;
            1
        } else {
            0
        };
        out[i] = d as u8;
    }
    out
}

fn is_low_s(s: &[u8]) -> bool {
    s <= &HALF_ORDER[..]
}

#[test]
fn fixed_signature_verifies_against_the_uncompressed_point() {
    let (pair, rng) = key_pair();
    let public_key = pair.public_key().as_ref().to_vec();
    assert_eq!(
        public_key.len(),
        65,
        "ring exports the uncompressed SEC1 point"
    );
    assert_eq!(public_key[0], 0x04);
    let sig = pair.sign(&rng, MESSAGE).expect("sign");
    assert_eq!(sig.as_ref().len(), 64, "fixed-length r||s");
    assert!(verify(&public_key, sig.as_ref()));
    assert!(!verify(&public_key, &[0u8; 64]));
}

#[test]
fn the_compressed_point_is_refused_by_ring() {
    let (pair, rng) = key_pair();
    let public_key = pair.public_key().as_ref();
    let x = &public_key[1..33];
    let y_is_odd = public_key[64] & 1 == 1;
    let mut compressed = vec![if y_is_odd { 0x03 } else { 0x02 }];
    compressed.extend_from_slice(x);
    let sig = pair.sign(&rng, MESSAGE).expect("sign");
    assert!(verify(public_key, sig.as_ref()));
    assert!(
        !verify(&compressed, sig.as_ref()),
        "ring 0.17 takes only the uncompressed point"
    );
}

#[test]
fn ring_accepts_the_high_s_twin_so_the_caller_must_refuse_it() {
    let (pair, rng) = key_pair();
    let public_key = pair.public_key().as_ref();
    let sig = pair.sign(&rng, MESSAGE).expect("sign");
    let (r, s) = sig.as_ref().split_at(32);
    let mut twin = r.to_vec();
    twin.extend_from_slice(&negate_s(s));
    assert!(verify(public_key, sig.as_ref()));
    assert!(verify(public_key, &twin), "ring does not refuse high S");
    let (low, high) = if is_low_s(s) {
        (sig.as_ref().to_vec(), twin)
    } else {
        (twin, sig.as_ref().to_vec())
    };
    assert!(is_low_s(&low[32..]));
    assert!(!is_low_s(&high[32..]));
}

#[test]
fn der_signatures_need_the_asn1_algorithm() {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .expect("generate");
    let pair = EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        pkcs8.as_ref(),
        &rng,
    )
    .expect("load");
    let der = pair.sign(&rng, MESSAGE).expect("sign");
    assert!(
        !verify(pair.public_key().as_ref(), der.as_ref()),
        "the fixed verifier refuses a DER signature"
    );
    assert!(
        UnparsedPublicKey::new(
            &signature::ECDSA_P256_SHA256_ASN1,
            pair.public_key().as_ref()
        )
        .verify(MESSAGE, der.as_ref())
        .is_ok()
    );
}
