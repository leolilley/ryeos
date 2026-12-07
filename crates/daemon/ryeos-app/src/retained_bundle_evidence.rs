//! Historical signed Bundle evidence checks shared by retained-source owners.
//! These authenticate bytes only; callers own admission and exact source joins.

use anyhow::{Context as _, Result, ensure};
use ryeos_state::objects::{
    RetainedBundleSignerKey, RetainedSignatureEnvelope, RetainedSignedBundleItem,
    RetainedSignedBundleManifest,
};

/// Refuse retained signed evidence whose signer is revoked now, for a
/// consumer that uses the evidence to drive a new act (materialize or run a
/// retained runtime, grant a qualification). The verification functions
/// below stay historical: a consumer that only reports what was retained does
/// not call this, and a signer that is merely retired still stands. Each
/// pair is a signer fingerprint and the digest of the content it signed.
pub(crate) fn refuse_revoked_retained_signers<'a>(
    trust_store: &ryeos_engine::trust::TrustStore,
    signed: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<(), ryeos_engine::trust::RetainedSignerRevoked> {
    for (fingerprint, content_digest) in signed {
        trust_store.refuse_retained_signer_revoked(fingerprint, content_digest)?;
    }
    Ok(())
}

/// The signer and signed-content digests of one retained executor chain: the
/// signed manifest ref (whose body is the executor domain and the manifest
/// hash) and the ItemSource sidecar (whose body is the canonical ItemSource
/// object).
pub(crate) fn retained_executor_signed_digests(
    signer_fingerprint: &str,
    manifest_hash: &str,
    item_source_hash: &str,
) -> [(String, String); 2] {
    let ref_body = format!(
        "{}\n{manifest_hash}\n",
        ryeos_engine::executor_resolution::EXECUTOR_MANIFEST_REF_DOMAIN
    );
    [
        (
            signer_fingerprint.to_owned(),
            lillux::sha256_hex(ref_body.as_bytes()),
        ),
        (signer_fingerprint.to_owned(), item_source_hash.to_owned()),
    ]
}

pub(crate) fn verify_retained_signed_bundle_item(
    item: &RetainedSignedBundleItem,
    signer: &RetainedBundleSignerKey,
    signed_bytes: &[u8],
) -> Result<()> {
    ensure!(
        item.signer_fingerprint == signer.signer_fingerprint,
        "retained recipe item signer differs from its selected verifier"
    );
    verify_retained_signed_envelope(
        signed_bytes,
        &item.signed_blob_hash,
        &item.raw_content_digest,
        &item.signature_envelope,
        signer,
    )?;
    Ok(())
}

pub(crate) fn verify_retained_signed_envelope(
    signed_bytes: &[u8],
    signed_hash: &str,
    body_hash: &str,
    envelope: &RetainedSignatureEnvelope,
    signer: &RetainedBundleSignerKey,
) -> Result<String> {
    ensure!(
        lillux::sha256_hex(signed_bytes) == signed_hash,
        "retained signed source bytes differ from their address"
    );
    let key = retained_verifier(signer)?;
    let signed = std::str::from_utf8(signed_bytes)?;
    let (raw, header) = lillux::signature::strip_canonical_signature_with_envelope(
        signed,
        &envelope.prefix,
        envelope.suffix.as_deref(),
        envelope.after_shebang,
    )?;
    let header = header.context("retained source has no canonical signature header")?;
    ensure!(
        lillux::sha256_hex(raw.as_bytes()) == body_hash
            && lillux::signature::is_valid_signature_for(
                &header.content_hash,
                &header.signature_b64,
                &header.signer_fingerprint,
                &raw,
                &key,
                &signer.signer_fingerprint,
            ),
        "retained source signature or parsed body changed"
    );
    Ok(raw)
}

pub(crate) fn verify_retained_signed_bundle_manifest(
    manifest: &RetainedSignedBundleManifest,
    signer: &RetainedBundleSignerKey,
    signed_bytes: &[u8],
) -> Result<()> {
    ensure!(
        manifest.signer_fingerprint == signer.signer_fingerprint
            && lillux::sha256_hex(signed_bytes) == manifest.signed_blob_hash,
        "retained Bundle manifest signer differs from historical verifier"
    );
    let identity = ryeos_engine::plan_builder::verify_retained_signed_bundle_manifest_bytes(
        signed_bytes,
        &manifest.bundle_name,
        &manifest.signer_fingerprint,
        &retained_verifier(signer)?,
    )?;
    ensure!(
        identity.body_digest == manifest.body_digest
            && identity.name == manifest.bundle_name
            && identity.signer_fingerprint == manifest.signer_fingerprint,
        "retained signed Bundle manifest identity changed"
    );
    Ok(())
}

pub(crate) fn retained_verifier(
    signer: &RetainedBundleSignerKey,
) -> Result<lillux::crypto::VerifyingKey> {
    let key = crate::keys::tagged_key(
        &signer.verifying_key,
        "retained recipe verifier",
        &crate::keys::KeyRefusals {
            not_ed25519: "retained recipe verifier is not Ed25519",
            wrong_length: "retained recipe verifier length changed",
            malformed: "retained recipe verifier is malformed",
        },
    )?;
    ensure!(
        key.fingerprint().to_hex() == signer.signer_fingerprint,
        "retained recipe verifier differs from fingerprint"
    );
    key.as_ed25519()
        .copied()
        .ok_or_else(|| anyhow::anyhow!("key is not an Ed25519 key"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lillux::crypto::SigningKey;
    use ryeos_engine::trust::{
        SignerRecord, SignerRole, SignerScope, SignerSpace, SignerStatus, TrustStore,
    };

    fn store_with(key: &SigningKey, status: SignerStatus) -> TrustStore {
        let node = SigningKey::from_bytes(&[203; 32]);
        let record = SignerRecord::new(
            &key.verifying_key(),
            "fixture publisher",
            SignerRole::Publisher,
            SignerScope {
                spaces: vec![SignerSpace::Bundle],
                kinds: vec!["*".to_owned()],
                projects: Vec::new(),
            },
            status,
        );
        TrustStore::from_registry(node.verifying_key(), vec![record]).unwrap()
    }

    fn signed_fixture(key: &SigningKey) -> (String, String, String) {
        let body = "retained: evidence\n";
        let signed = lillux::signature::sign_content(body, key, "#", None);
        let header =
            lillux::signature::parse_signature_line(signed.lines().next().unwrap(), "#", None)
                .unwrap();
        (signed, header.content_hash, header.signer_fingerprint)
    }

    #[test]
    fn acting_consumers_refuse_a_signer_revoked_now() {
        let key = SigningKey::from_bytes(&[51; 32]);
        let (_, digest, fingerprint) = signed_fixture(&key);
        let store = store_with(&key, SignerStatus::Revoked);
        let refusal =
            refuse_revoked_retained_signers(&store, [(fingerprint.as_str(), digest.as_str())])
                .unwrap_err();
        assert_eq!(refusal.code(), "retained_signer_revoked");
        assert_eq!(refusal.standing_code(), "signer_revoked");
    }

    #[test]
    fn acting_consumers_keep_a_merely_retired_or_active_signer() {
        let key = SigningKey::from_bytes(&[52; 32]);
        let (_, digest, fingerprint) = signed_fixture(&key);
        for status in [SignerStatus::Retired, SignerStatus::Active] {
            let store = store_with(&key, status);
            refuse_revoked_retained_signers(&store, [(fingerprint.as_str(), digest.as_str())])
                .expect("retained content of a non-revoked signer stands");
        }
    }

    #[test]
    fn reporting_verification_stands_whatever_happened_to_the_key() {
        let key = SigningKey::from_bytes(&[53; 32]);
        let (signed, digest, fingerprint) = signed_fixture(&key);
        // The signer is revoked now, so an acting consumer refuses it ...
        let store = store_with(&key, SignerStatus::Revoked);
        assert!(
            refuse_revoked_retained_signers(&store, [(fingerprint.as_str(), digest.as_str())])
                .is_err()
        );
        // ... while the historical verification that only reports still
        // authenticates the retained bytes.
        let signer = RetainedBundleSignerKey {
            signer_fingerprint: fingerprint.clone(),
            verifying_key: format!(
                "ed25519:{}",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    key.verifying_key().to_bytes()
                )
            ),
        };
        let body = verify_retained_signed_envelope(
            signed.as_bytes(),
            &lillux::sha256_hex(signed.as_bytes()),
            &lillux::sha256_hex(b"retained: evidence\n"),
            &RetainedSignatureEnvelope {
                prefix: "#".to_owned(),
                suffix: None,
                after_shebang: false,
            },
            &signer,
        )
        .unwrap();
        assert_eq!(body, "retained: evidence\n");
    }

    #[test]
    fn executor_chain_digests_match_what_the_signatures_cover() {
        let key = SigningKey::from_bytes(&[54; 32]);
        let manifest_hash = "ab".repeat(32);
        let signed_ref = lillux::signature::sign_content(
            &format!(
                "{}\n{manifest_hash}\n",
                ryeos_engine::executor_resolution::EXECUTOR_MANIFEST_REF_DOMAIN
            ),
            &key,
            "#",
            None,
        );
        let header =
            lillux::signature::parse_signature_line(signed_ref.lines().next().unwrap(), "#", None)
                .unwrap();
        let digests = retained_executor_signed_digests(
            &header.signer_fingerprint,
            &manifest_hash,
            &"cd".repeat(32),
        );
        assert_eq!(digests[0].1, header.content_hash);
        assert_eq!(digests[1].1, "cd".repeat(32));
    }
}
