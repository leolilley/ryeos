//! The v2 signature envelope.
//!
//! A v2 line is
//! `<prefix> ryeos:signed:v2:<signed_at>:<content_hash>:<algorithm>:<sig_b64>:sha256:<fp> <suffix?>`.
//!
//! The signature covers a domain-separated payload (see [`signed_payload_v2`])
//! rather than the bare content hash, so the same bytes signed for one purpose
//! cannot be replayed as another. The signer's tagged fingerprint, the
//! `signed_at` claim and the signature's own algorithm tag are bound into the
//! signed bytes. The domain is not written on the line: the verifier states
//! which domain it expects.
//!
//! Verification goes only through Lillux's one key path ([`PublicKey`]): the
//! algorithm on the line must equal the algorithm of the key record, a
//! signature's length is judged by that key, and an unknown algorithm tag is a
//! typed refusal at parse. Nothing here calls a signature library to verify.

use crate::crypto::{Fingerprint, KeyAlgorithm, PublicKey, TaggedSignature};
use crate::signature::{
    SIGNATURE_PREFIX, content_hash, fixed_hex_digest, is_signature_line, preferred_newline,
    split_shebang_body, strip_signature_lines_with_envelope,
};
use ed25519_dalek::{Signer as _, SigningKey};

/// Marker that opens a v2 signature line's payload area.
pub const SIGNATURE_PREFIX_V2: &str = "ryeos:signed:v2:";

/// Marker that opens a witness stamp line's payload area.
pub const WITNESS_PREFIX_V2: &str = "ryeos:witness:v2:";

const SIGNED_PAYLOAD_V2_HEADER: &str = "ryeos-signed-v2";
const WITNESS_PAYLOAD_V2_HEADER: &str = "ryeos-witness-v2";
const FINGERPRINT_TAG: &str = "sha256";

/// Message of the refusal for a line signed before the v2 envelope.
pub const SIGNATURE_ENVELOPE_V1_MESSAGE: &str = "this file was signed before the v2 envelope; re-sign it with the current tools, or reinstall from a current build";

/// What a signature is for. A signature made under one domain never verifies
/// under another. This is a closed list of mechanisms; it carries no
/// consumer policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Domain {
    Item,
    BundleManifest,
    TrustDocument,
    NodePolicy,
    AuthorizedKeyGrant,
    ReleaseRecord,
    PublicationIndex,
    RuntimeSnapshot,
    Evidence,
    OwnerHeadStatement,
    ExportHeadAttestation,
}

impl Domain {
    /// Every domain, for exhaustive iteration.
    pub const ALL: [Domain; 11] = [
        Domain::Item,
        Domain::BundleManifest,
        Domain::TrustDocument,
        Domain::NodePolicy,
        Domain::AuthorizedKeyGrant,
        Domain::ReleaseRecord,
        Domain::PublicationIndex,
        Domain::RuntimeSnapshot,
        Domain::Evidence,
        Domain::OwnerHeadStatement,
        Domain::ExportHeadAttestation,
    ];

    /// The stable string bound into the signed payload.
    pub const fn as_str(self) -> &'static str {
        match self {
            Domain::Item => "item",
            Domain::BundleManifest => "bundle-manifest",
            Domain::TrustDocument => "trust-document",
            Domain::NodePolicy => "node-policy",
            Domain::AuthorizedKeyGrant => "authorized-key-grant",
            Domain::ReleaseRecord => "release-record",
            Domain::PublicationIndex => "publication-index",
            Domain::RuntimeSnapshot => "runtime-snapshot",
            Domain::Evidence => "evidence",
            Domain::OwnerHeadStatement => "owner-head-statement",
            Domain::ExportHeadAttestation => "export-head-attestation",
        }
    }
}

/// Typed refusal from the v2 envelope readers and signers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureEnvelopeError {
    /// The line is signed with the pre-v2 envelope. There is no fallback reader.
    V1,
    /// The line carries the signature marker but its fields are malformed.
    Malformed,
    /// The line names a signature algorithm this build does not know.
    AlgorithmUnknown { tag: String },
    /// The line does not carry a signature in the expected comment envelope.
    NotASignatureLine,
    /// A signature line sits outside its canonical position.
    OutOfPosition,
    /// More than one signature line is present.
    Duplicate,
    /// The signing key is refused by the key path (a weak or small-order key).
    SigningKeyRefused,
}

impl SignatureEnvelopeError {
    /// Stable machine-readable code.
    pub const fn code(&self) -> &'static str {
        match self {
            SignatureEnvelopeError::V1 => "signature_envelope_v1",
            SignatureEnvelopeError::Malformed => "signature_envelope_malformed",
            SignatureEnvelopeError::AlgorithmUnknown { .. } => "signature_algorithm_unknown",
            SignatureEnvelopeError::NotASignatureLine => "signature_envelope_absent",
            SignatureEnvelopeError::OutOfPosition => "signature_envelope_out_of_position",
            SignatureEnvelopeError::Duplicate => "signature_envelope_duplicate",
            SignatureEnvelopeError::SigningKeyRefused => "signature_signing_key_refused",
        }
    }
}

impl std::fmt::Display for SignatureEnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignatureEnvelopeError::V1 => f.write_str(SIGNATURE_ENVELOPE_V1_MESSAGE),
            SignatureEnvelopeError::Malformed => {
                f.write_str("item contains a malformed signature envelope")
            }
            SignatureEnvelopeError::AlgorithmUnknown { tag } => {
                write!(f, "signature algorithm {tag:?} is not supported")
            }
            SignatureEnvelopeError::NotASignatureLine => {
                f.write_str("line is not a signature envelope")
            }
            SignatureEnvelopeError::OutOfPosition => {
                f.write_str("item contains a signature envelope outside its canonical position")
            }
            SignatureEnvelopeError::Duplicate => {
                f.write_str("item contains more than one signature envelope")
            }
            SignatureEnvelopeError::SigningKeyRefused => {
                f.write_str("the signing key is refused by the key path")
            }
        }
    }
}

impl std::error::Error for SignatureEnvelopeError {}

/// The tagged form of a fingerprint: `sha256:<64 lowercase hex>`.
pub fn tagged_fingerprint(fingerprint: &Fingerprint) -> String {
    format!("{FINGERPRINT_TAG}:{}", fingerprint.to_hex())
}

/// Parse `sha256:<64 lowercase hex>`; a bare hex string is refused.
pub fn parse_tagged_fingerprint(text: &str) -> Option<Fingerprint> {
    let hex = text.strip_prefix(FINGERPRINT_TAG)?.strip_prefix(':')?;
    Fingerprint::parse(hex).ok()
}

fn signer_public_key(key: &SigningKey) -> Result<PublicKey, SignatureEnvelopeError> {
    PublicKey::from_ed25519(key.verifying_key())
        .map_err(|_| SignatureEnvelopeError::SigningKeyRefused)
}

/// Fields of a parsed v2 signature line. `signed_at` is the signer's claim:
/// it is covered by the signature but is not independently attested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureHeaderV2 {
    pub signed_at: String,
    pub content_hash: String,
    /// The signature and the algorithm it names; the algorithm is bound under
    /// the signature and must equal the verifying key's.
    pub signature: TaggedSignature,
    pub signer_fingerprint: Fingerprint,
}

/// The exact bytes a v2 signature covers:
/// `"ryeos-signed-v2\n" + domain + "\n" + signed_at + "\n" + content_hash + "\n" + "sha256:" + fp + "\n" + algorithm`.
pub fn signed_payload_v2(
    domain: Domain,
    signed_at: &str,
    content_hash: &str,
    signer_fingerprint: &Fingerprint,
    algorithm: KeyAlgorithm,
) -> Vec<u8> {
    format!(
        "{SIGNED_PAYLOAD_V2_HEADER}\n{}\n{signed_at}\n{content_hash}\n{}\n{}",
        domain.as_str(),
        tagged_fingerprint(signer_fingerprint),
        algorithm.tag()
    )
    .into_bytes()
}

/// Like [`sign_content_v2`] but takes the signed-at claim explicitly, for
/// byte-deterministic fixtures and golden vectors.
pub fn sign_content_v2_at(
    body: &str,
    domain: Domain,
    signing_key: &SigningKey,
    prefix: &str,
    suffix: Option<&str>,
    signed_at: &str,
) -> Result<String, SignatureEnvelopeError> {
    sign_content_v2_at_with_options(body, domain, signing_key, prefix, suffix, signed_at, false)
}

pub fn sign_content_v2_at_with_options(
    body: &str,
    domain: Domain,
    signing_key: &SigningKey,
    prefix: &str,
    suffix: Option<&str>,
    signed_at: &str,
    after_shebang: bool,
) -> Result<String, SignatureEnvelopeError> {
    let public = signer_public_key(signing_key)?;
    let (shebang, rest) = split_shebang_body(body, after_shebang);
    let newline = preferred_newline(body);
    // As in v1, the signature covers every byte except its own line; a
    // shebang is signed like the rest, and `after_shebang` only places the line.
    let signed_content = match shebang {
        Some(shebang) => format!("{shebang}{newline}{rest}"),
        None => rest.to_owned(),
    };
    let hash = content_hash(&signed_content);
    let fingerprint = public.fingerprint();
    let algorithm = public.algorithm();
    let payload = signed_payload_v2(domain, signed_at, &hash, &fingerprint, algorithm);
    let signature: ed25519_dalek::Signature = signing_key.sign(&payload);
    let tagged = TaggedSignature {
        algorithm,
        signature: crate::crypto::KeySignature::from_bytes(&signature.to_bytes())
            .map_err(|_| SignatureEnvelopeError::Malformed)?,
    }
    .to_tagged_string();
    let fp = tagged_fingerprint(&fingerprint);

    let sig_line = match suffix {
        Some(s) => format!("{prefix} {SIGNATURE_PREFIX_V2}{signed_at}:{hash}:{tagged}:{fp} {s}"),
        None => format!("{prefix} {SIGNATURE_PREFIX_V2}{signed_at}:{hash}:{tagged}:{fp}"),
    };

    Ok(match shebang {
        Some(shebang) => format!("{shebang}{newline}{sig_line}{newline}{rest}"),
        None => format!("{sig_line}{newline}{rest}"),
    })
}

pub fn sign_content_v2(
    body: &str,
    domain: Domain,
    signing_key: &SigningKey,
    prefix: &str,
    suffix: Option<&str>,
) -> Result<String, SignatureEnvelopeError> {
    sign_content_v2_with_options(body, domain, signing_key, prefix, suffix, false)
}

pub fn sign_content_v2_with_options(
    body: &str,
    domain: Domain,
    signing_key: &SigningKey,
    prefix: &str,
    suffix: Option<&str>,
    after_shebang: bool,
) -> Result<String, SignatureEnvelopeError> {
    sign_content_v2_at_with_options(
        body,
        domain,
        signing_key,
        prefix,
        suffix,
        &crate::time::iso8601_now(),
        after_shebang,
    )
}

fn envelope_signature(
    algorithm_tag: &str,
    signature_b64: &str,
) -> Result<TaggedSignature, SignatureEnvelopeError> {
    TaggedSignature::parse(&format!("{algorithm_tag}:{signature_b64}")).map_err(|error| match error
    {
        crate::crypto::key::SignatureParseError::UnknownAlgorithm { tag } => {
            SignatureEnvelopeError::AlgorithmUnknown { tag }
        }
        _ => SignatureEnvelopeError::Malformed,
    })
}

/// Parse one v2 signature line. A v1 line is refused with
/// [`SignatureEnvelopeError::V1`]; a line without the signature marker is
/// [`SignatureEnvelopeError::NotASignatureLine`]; an unknown algorithm tag is
/// [`SignatureEnvelopeError::AlgorithmUnknown`].
pub fn parse_signature_line_v2(
    line: &str,
    prefix: &str,
    suffix: Option<&str>,
) -> Result<SignatureHeaderV2, SignatureEnvelopeError> {
    let trimmed = line.trim();
    let after_prefix = trimmed
        .strip_prefix(prefix)
        .ok_or(SignatureEnvelopeError::NotASignatureLine)?
        .trim_start();
    let payload_area = after_prefix
        .strip_prefix(SIGNATURE_PREFIX)
        .ok_or(SignatureEnvelopeError::NotASignatureLine)?;
    let payload_area = match suffix {
        Some(s) => payload_area
            .trim_end()
            .strip_suffix(s)
            .ok_or(SignatureEnvelopeError::Malformed)?
            .trim_end(),
        None => payload_area.trim_end(),
    };
    let payload = payload_area
        .strip_prefix("v2:")
        .ok_or(SignatureEnvelopeError::V1)?;
    // Right to left: fp hex, "sha256", sig_b64, algorithm, content_hash, then
    // whatever remains is `signed_at` (an ISO time with colons of its own).
    let parts: Vec<&str> = payload.rsplitn(6, ':').collect();
    if parts.len() != 6 || parts.iter().any(|part| part.is_empty()) {
        return Err(SignatureEnvelopeError::Malformed);
    }
    if parts[1] != FINGERPRINT_TAG {
        return Err(SignatureEnvelopeError::Malformed);
    }
    let signer_fingerprint =
        Fingerprint::parse(parts[0]).map_err(|_| SignatureEnvelopeError::Malformed)?;
    let signature = envelope_signature(parts[3], parts[2])?;
    Ok(SignatureHeaderV2 {
        signed_at: parts[5].to_string(),
        content_hash: parts[4].to_string(),
        signature,
        signer_fingerprint,
    })
}

/// v2 counterpart of the v1 canonical strip: remove the one accepted
/// signature line and return the exact remaining bytes and the parsed header.
/// A v1 line is refused with [`SignatureEnvelopeError::V1`].
pub fn strip_canonical_signature_v2(
    content: &str,
    prefix: &str,
    suffix: Option<&str>,
    after_shebang: bool,
) -> Result<(String, Option<SignatureHeaderV2>), SignatureEnvelopeError> {
    let has_shebang = after_shebang
        && content
            .lines()
            .next()
            .is_some_and(|line| line.starts_with("#!"));
    let mut header = None;
    for (index, line) in content.lines().enumerate() {
        if is_signature_line(line, prefix, suffix) {
            let parsed = parse_signature_line_v2(line, prefix, suffix).map_err(|e| match e {
                SignatureEnvelopeError::NotASignatureLine => SignatureEnvelopeError::Malformed,
                other => other,
            })?;
            if index != 0 && !(has_shebang && index == 1) {
                return Err(SignatureEnvelopeError::OutOfPosition);
            }
            if header.replace(parsed).is_some() {
                return Err(SignatureEnvelopeError::Duplicate);
            }
        }
    }
    Ok((
        strip_signature_lines_with_envelope(content, prefix, suffix),
        header,
    ))
}

/// Verify a v2 header's signature under the expected `domain` with `key`.
/// The header's algorithm tag must equal the key's algorithm, and the
/// signature's length is judged by that key.
pub fn verify_signature_v2(
    domain: Domain,
    header: &SignatureHeaderV2,
    key: &PublicKey,
) -> Result<(), crate::crypto::key::VerifyError> {
    let payload = signed_payload_v2(
        domain,
        &header.signed_at,
        &header.content_hash,
        &header.signer_fingerprint,
        header.signature.algorithm,
    );
    key.verify_tagged(&payload, &header.signature)
}

/// The single v2 validity check. True only when the header's content hash
/// matches `body`, `key` fingerprints to the header's fingerprint, and the
/// signature verifies under `domain` with the algorithm the line names.
pub fn is_valid_signature_v2_for(
    domain: Domain,
    header: &SignatureHeaderV2,
    body: &str,
    key: &PublicKey,
) -> bool {
    let expected_hash = fixed_hex_digest(body.as_bytes());
    if header.content_hash.as_bytes() != expected_hash.as_slice() {
        return false;
    }
    if header.signer_fingerprint != key.fingerprint() {
        return false;
    }
    verify_signature_v2(domain, header, key).is_ok()
}

/// Like [`is_valid_signature_v2_for`] but resolves the key from the header's
/// fingerprint. A fingerprint the lookup does not know is a failure.
pub fn is_valid_signature_v2_with_lookup(
    domain: Domain,
    header: &SignatureHeaderV2,
    body: &str,
    lookup: impl FnOnce(&Fingerprint) -> Option<PublicKey>,
) -> bool {
    match lookup(&header.signer_fingerprint) {
        Some(key) => is_valid_signature_v2_for(domain, header, body, &key),
        None => false,
    }
}

/// Fields of a parsed witness stamp line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessHeaderV2 {
    pub witnessed_at: String,
    pub witness_seq: u64,
    pub envelope_digest: String,
    pub signature: TaggedSignature,
    pub node_fingerprint: Fingerprint,
}

/// The exact bytes a witness stamp covers:
/// `"ryeos-witness-v2\n" + envelope_digest + "\n" + witnessed_at + "\n" + witness_seq + "\n" + "sha256:" + node_fp + "\n" + algorithm`.
pub fn witness_payload_v2(
    envelope_digest: &str,
    witnessed_at: &str,
    witness_seq: u64,
    node_fingerprint: &Fingerprint,
    algorithm: KeyAlgorithm,
) -> Vec<u8> {
    format!(
        "{WITNESS_PAYLOAD_V2_HEADER}\n{envelope_digest}\n{witnessed_at}\n{witness_seq}\n{}\n{}",
        tagged_fingerprint(node_fingerprint),
        algorithm.tag()
    )
    .into_bytes()
}

/// Build a witness stamp line:
/// `<prefix> ryeos:witness:v2:<witnessed_at>:<witness_seq>:<envelope_digest>:<algorithm>:<sig_b64>:sha256:<node_fp> <suffix?>`.
/// The result has no trailing newline. Nothing is persisted here.
pub fn sign_witness_v2(
    envelope_digest: &str,
    witnessed_at: &str,
    witness_seq: u64,
    node_key: &SigningKey,
    prefix: &str,
    suffix: Option<&str>,
) -> Result<String, SignatureEnvelopeError> {
    let public = signer_public_key(node_key)?;
    let fingerprint = public.fingerprint();
    let algorithm = public.algorithm();
    let payload = witness_payload_v2(
        envelope_digest,
        witnessed_at,
        witness_seq,
        &fingerprint,
        algorithm,
    );
    let signature: ed25519_dalek::Signature = node_key.sign(&payload);
    let tagged = TaggedSignature {
        algorithm,
        signature: crate::crypto::KeySignature::from_bytes(&signature.to_bytes())
            .map_err(|_| SignatureEnvelopeError::Malformed)?,
    }
    .to_tagged_string();
    let fp = tagged_fingerprint(&fingerprint);
    let body = format!(
        "{prefix} {WITNESS_PREFIX_V2}{witnessed_at}:{witness_seq}:{envelope_digest}:{tagged}:{fp}"
    );
    Ok(match suffix {
        Some(s) => format!("{body} {s}"),
        None => body,
    })
}

/// Parse a witness stamp line.
pub fn parse_witness_line_v2(
    line: &str,
    prefix: &str,
    suffix: Option<&str>,
) -> Result<WitnessHeaderV2, SignatureEnvelopeError> {
    let after_prefix = line
        .trim()
        .strip_prefix(prefix)
        .ok_or(SignatureEnvelopeError::NotASignatureLine)?
        .trim_start();
    let payload = after_prefix
        .strip_prefix(WITNESS_PREFIX_V2)
        .ok_or(SignatureEnvelopeError::NotASignatureLine)?;
    let payload = match suffix {
        Some(s) => payload
            .trim_end()
            .strip_suffix(s)
            .ok_or(SignatureEnvelopeError::Malformed)?
            .trim_end(),
        None => payload.trim_end(),
    };
    // Right to left: fp hex, "sha256", sig_b64, algorithm, envelope_digest,
    // witness_seq, then the rest is `witnessed_at`.
    let parts: Vec<&str> = payload.rsplitn(7, ':').collect();
    if parts.len() != 7 || parts.iter().any(|part| part.is_empty()) {
        return Err(SignatureEnvelopeError::Malformed);
    }
    if parts[1] != FINGERPRINT_TAG {
        return Err(SignatureEnvelopeError::Malformed);
    }
    let witness_seq = parts[5]
        .parse::<u64>()
        .map_err(|_| SignatureEnvelopeError::Malformed)?;
    let node_fingerprint =
        Fingerprint::parse(parts[0]).map_err(|_| SignatureEnvelopeError::Malformed)?;
    let signature = envelope_signature(parts[3], parts[2])?;
    Ok(WitnessHeaderV2 {
        witnessed_at: parts[6].to_string(),
        witness_seq,
        envelope_digest: parts[4].to_string(),
        signature,
        node_fingerprint,
    })
}

/// Verify a witness stamp against the node's key. The key must fingerprint to
/// the stamp's node fingerprint and its algorithm must equal the stamp's.
pub fn verify_witness_v2(header: &WitnessHeaderV2, node_key: &PublicKey) -> bool {
    if header.node_fingerprint != node_key.fingerprint() {
        return false;
    }
    let payload = witness_payload_v2(
        &header.envelope_digest,
        &header.witnessed_at,
        header.witness_seq,
        &header.node_fingerprint,
        header.signature.algorithm,
    );
    node_key.verify_tagged(&payload, &header.signature).is_ok()
}

#[cfg(test)]
mod tests;
