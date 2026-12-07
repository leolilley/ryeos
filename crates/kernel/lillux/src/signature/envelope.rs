//! The signature envelope.
//!
//! A signature line is
//! `<prefix> ryeos:signed:<signed_at>:<content_hash>:<algorithm>:<sig_b64>:<fp> <suffix?>`.
//!
//! The signature covers a domain-separated payload (see [`signed_payload`])
//! rather than the bare content hash, so the same bytes signed for one purpose
//! cannot be replayed as another. The signer's fingerprint (64 lowercase hex, the same for every algorithm), the
//! `signed_at` claim and the signature's own algorithm tag are bound into the
//! signed bytes. The domain is not written on the line: the verifier states
//! which domain it expects.
//!
//! Verification goes only through Lillux's one key path ([`PublicKey`]): the
//! algorithm on the line must equal the algorithm of the key record, a
//! signature's length is judged by that key, and an unknown algorithm tag is a
//! typed refusal at parse. Nothing here calls a signature library to verify.

use super::{
    ItemContentFramed, SIGNATURE_PREFIX, content_hash, fixed_hex_digest, is_signature_line,
    preferred_newline, refuse_framed_item_content, split_shebang_body,
    strip_signature_lines_with_envelope,
};
use crate::crypto::{Ed25519SigningKey, Fingerprint, KeyAlgorithm, PublicKey, TaggedSignature};

/// Marker that opens a witness stamp line's payload area.
pub const WITNESS_PREFIX: &str = "ryeos:witness:";

const SIGNED_PAYLOAD_DOMAIN: &str = "ryeos-signed";
const WITNESS_PAYLOAD_DOMAIN: &str = "ryeos-witness";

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

/// Typed refusal from the envelope readers and signers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureEnvelopeError {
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
}

impl SignatureEnvelopeError {
    /// Stable machine-readable code.
    pub const fn code(&self) -> &'static str {
        match self {
            SignatureEnvelopeError::Malformed => "signature_envelope_malformed",
            SignatureEnvelopeError::AlgorithmUnknown { .. } => "signature_algorithm_unknown",
            SignatureEnvelopeError::NotASignatureLine => "signature_envelope_absent",
            SignatureEnvelopeError::OutOfPosition => "signature_envelope_out_of_position",
            SignatureEnvelopeError::Duplicate => "signature_envelope_duplicate",
        }
    }
}

impl std::fmt::Display for SignatureEnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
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
        }
    }
}

impl std::error::Error for SignatureEnvelopeError {}

/// Fields of a parsed signature line. `signed_at` is the signer's claim:
/// it is covered by the signature but is not independently attested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureHeader {
    pub signed_at: String,
    pub content_hash: String,
    /// The signature and the algorithm it names; the algorithm is bound under
    /// the signature and must equal the verifying key's.
    pub signature: TaggedSignature,
    pub signer_fingerprint: Fingerprint,
}

/// The exact bytes a signature covers:
/// `"ryeos-signed\n" + domain + "\n" + signed_at + "\n" + content_hash + "\n" + fp + "\n" + algorithm`.
pub fn signed_payload(
    domain: Domain,
    signed_at: &str,
    content_hash: &str,
    signer_fingerprint: &Fingerprint,
    algorithm: KeyAlgorithm,
) -> Vec<u8> {
    format!(
        "{SIGNED_PAYLOAD_DOMAIN}\n{}\n{signed_at}\n{content_hash}\n{}\n{}",
        domain.as_str(),
        signer_fingerprint.to_hex(),
        algorithm.tag()
    )
    .into_bytes()
}

/// [`signed_payload`] in a fixed stack buffer, for the bounded signer that
/// allocates only its output. `None` when the pieces would not fit.
pub(super) fn signed_payload_fixed(
    domain: Domain,
    signed_at: &[u8],
    content_hash: &[u8; 64],
    fingerprint_hex: &[u8; 64],
    algorithm_tag: &str,
) -> Option<([u8; 256], usize)> {
    let mut buffer = [0u8; 256];
    let mut used = 0_usize;
    for part in [
        SIGNED_PAYLOAD_DOMAIN.as_bytes(),
        b"\n",
        domain.as_str().as_bytes(),
        b"\n",
        signed_at,
        b"\n",
        content_hash,
        b"\n",
        fingerprint_hex,
        b"\n",
        algorithm_tag.as_bytes(),
    ] {
        let end = used.checked_add(part.len())?;
        buffer.get_mut(used..end)?.copy_from_slice(part);
        used = end;
    }
    Some((buffer, used))
}

/// The digest a signing prompt shows for a signature: the SHA-256 (lowercase
/// hex) of exactly the bytes [`signed_payload`] returns, so what a person
/// confirms is the framed message, domain included, not a bare content hash.
pub fn signed_payload_digest(
    domain: Domain,
    signed_at: &str,
    content_hash: &str,
    signer_fingerprint: &Fingerprint,
    algorithm: KeyAlgorithm,
) -> String {
    crate::cas::sha256_hex(&signed_payload(
        domain,
        signed_at,
        content_hash,
        signer_fingerprint,
        algorithm,
    ))
}

/// Like [`sign_content`] but takes the signed-at claim explicitly, for
/// byte-deterministic fixtures and golden vectors.
pub fn sign_content_at(
    body: &str,
    domain: Domain,
    signing_key: &Ed25519SigningKey,
    prefix: &str,
    suffix: Option<&str>,
    signed_at: &str,
) -> String {
    sign_content_at_with_options(body, domain, signing_key, prefix, suffix, signed_at, false)
}

pub fn sign_content_at_with_options(
    body: &str,
    domain: Domain,
    signing_key: &Ed25519SigningKey,
    prefix: &str,
    suffix: Option<&str>,
    signed_at: &str,
    after_shebang: bool,
) -> String {
    // Callers that sign a body they built themselves cannot start it with a
    // signing domain; a caller signing content it did not author uses
    // `try_sign_content_at_with_options` and reports the refusal.
    match try_sign_content_at_with_options(
        body,
        domain,
        signing_key,
        prefix,
        suffix,
        signed_at,
        after_shebang,
    ) {
        Ok(signed) => signed,
        Err(refused) => panic!("{refused}"),
    }
}

/// The signer: like [`sign_content_at_with_options`] but refuses content that
/// is a framed signing-domain message instead of panicking.
pub fn try_sign_content_at_with_options(
    body: &str,
    domain: Domain,
    signing_key: &Ed25519SigningKey,
    prefix: &str,
    suffix: Option<&str>,
    signed_at: &str,
    after_shebang: bool,
) -> Result<String, ItemContentFramed> {
    let public = signing_key.public_key();
    let (shebang, rest) = split_shebang_body(body, after_shebang);
    let newline = preferred_newline(body);
    // The signature covers every byte except its own line; a shebang is
    // signed like the rest, and `after_shebang` only places the line.
    let signed_content = match shebang {
        Some(shebang) => format!("{shebang}{newline}{rest}"),
        None => rest.to_owned(),
    };
    refuse_framed_item_content(&signed_content)?;
    let hash = content_hash(&signed_content);
    let fingerprint = public.fingerprint();
    let algorithm = public.algorithm();
    let payload = signed_payload(domain, signed_at, &hash, &fingerprint, algorithm);
    let tagged = TaggedSignature {
        algorithm,
        signature: signing_key.sign(&payload),
    }
    .to_tagged_string();
    let fp = fingerprint.to_hex();

    let sig_line = match suffix {
        Some(s) => format!("{prefix} {SIGNATURE_PREFIX}{signed_at}:{hash}:{tagged}:{fp} {s}"),
        None => format!("{prefix} {SIGNATURE_PREFIX}{signed_at}:{hash}:{tagged}:{fp}"),
    };

    Ok(match shebang {
        Some(shebang) => format!("{shebang}{newline}{sig_line}{newline}{rest}"),
        None => format!("{sig_line}{newline}{rest}"),
    })
}

/// [`sign_content_with_options`] that refuses framed signing-domain content.
pub fn try_sign_content_with_options(
    body: &str,
    domain: Domain,
    signing_key: &Ed25519SigningKey,
    prefix: &str,
    suffix: Option<&str>,
    after_shebang: bool,
) -> Result<String, ItemContentFramed> {
    try_sign_content_at_with_options(
        body,
        domain,
        signing_key,
        prefix,
        suffix,
        &crate::time::iso8601_now(),
        after_shebang,
    )
}

pub fn sign_content(
    body: &str,
    domain: Domain,
    signing_key: &Ed25519SigningKey,
    prefix: &str,
    suffix: Option<&str>,
) -> String {
    sign_content_with_options(body, domain, signing_key, prefix, suffix, false)
}

pub fn sign_content_with_options(
    body: &str,
    domain: Domain,
    signing_key: &Ed25519SigningKey,
    prefix: &str,
    suffix: Option<&str>,
    after_shebang: bool,
) -> String {
    sign_content_at_with_options(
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

/// Parse one signature line. A line without the signature marker is
/// [`SignatureEnvelopeError::NotASignatureLine`]; an unknown algorithm tag is
/// [`SignatureEnvelopeError::AlgorithmUnknown`].
pub fn parse_signature_line(
    line: &str,
    prefix: &str,
    suffix: Option<&str>,
) -> Result<SignatureHeader, SignatureEnvelopeError> {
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
    let payload = payload_area;
    // Right to left: fp hex, sig_b64, algorithm, content_hash, then whatever
    // remains is `signed_at` (an ISO time with colons of its own).
    let parts: Vec<&str> = payload.rsplitn(5, ':').collect();
    if parts.len() != 5 || parts.iter().any(|part| part.is_empty()) {
        return Err(SignatureEnvelopeError::Malformed);
    }
    let signer_fingerprint =
        Fingerprint::parse(parts[0]).map_err(|_| SignatureEnvelopeError::Malformed)?;
    let signature = envelope_signature(parts[2], parts[1])?;
    Ok(SignatureHeader {
        signed_at: parts[4].to_string(),
        content_hash: parts[3].to_string(),
        signature,
        signer_fingerprint,
    })
}

/// remove the one accepted
/// signature line and return the exact remaining bytes and the parsed header.
pub fn strip_canonical_signature(
    content: &str,
    prefix: &str,
    suffix: Option<&str>,
    after_shebang: bool,
) -> Result<(String, Option<SignatureHeader>), SignatureEnvelopeError> {
    let has_shebang = after_shebang
        && content
            .lines()
            .next()
            .is_some_and(|line| line.starts_with("#!"));
    let mut header = None;
    for (index, line) in content.lines().enumerate() {
        if is_signature_line(line, prefix, suffix) {
            let parsed = parse_signature_line(line, prefix, suffix).map_err(|e| match e {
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

/// Verify a header's signature under the expected `domain` with `key`.
/// The header's algorithm tag must equal the key's algorithm, and the
/// signature's length is judged by that key.
pub fn verify_signature(
    domain: Domain,
    header: &SignatureHeader,
    key: &PublicKey,
) -> Result<(), crate::crypto::key::VerifyError> {
    let payload = signed_payload(
        domain,
        &header.signed_at,
        &header.content_hash,
        &header.signer_fingerprint,
        header.signature.algorithm,
    );
    key.verify_tagged(&payload, &header.signature)
}

/// The single validity check. True only when the header's content hash
/// matches `body`, `key` fingerprints to the header's fingerprint, and the
/// signature verifies under `domain` with the algorithm the line names.
pub fn is_valid_signature_for(
    domain: Domain,
    header: &SignatureHeader,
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
    verify_signature(domain, header, key).is_ok()
}

/// Like [`is_valid_signature_for`] but resolves the key from the header's
/// fingerprint. A fingerprint the lookup does not know is a failure.
pub fn is_valid_signature_with_lookup(
    domain: Domain,
    header: &SignatureHeader,
    body: &str,
    lookup: impl FnOnce(&Fingerprint) -> Option<PublicKey>,
) -> bool {
    match lookup(&header.signer_fingerprint) {
        Some(key) => is_valid_signature_for(domain, header, body, &key),
        None => false,
    }
}

/// Authenticate a required leading envelope and borrow its exact body. The
/// same prefix/suffix parsing and signature-shaped line refusals apply as in
/// canonical item resolution. No body or header scratch allocation is needed;
/// caller-owned input, work and cryptography still need funding.
pub fn verified_leading_body<'a>(
    content: &'a str,
    domain: Domain,
    prefix: &str,
    suffix: Option<&str>,
    key: &PublicKey,
) -> anyhow::Result<&'a str> {
    let (line, body) = content.split_once('\n').unwrap_or((content, ""));
    anyhow::ensure!(
        !body
            .lines()
            .any(|line| is_signature_line(line, prefix, suffix)),
        "item contains a signature envelope outside its canonical position"
    );
    let header = parse_signature_line(line, prefix, suffix)
        .map_err(|error| anyhow::anyhow!("required leading signature envelope: {error}"))?;
    anyhow::ensure!(
        is_valid_signature_for(domain, &header, body, key),
        "invalid leading signature"
    );
    Ok(body)
}

/// Fields of a parsed witness stamp line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessHeader {
    pub witnessed_at: String,
    pub witness_seq: u64,
    pub envelope_digest: String,
    pub signature: TaggedSignature,
    pub node_fingerprint: Fingerprint,
}

/// The exact bytes a witness stamp covers:
/// `"ryeos-witness\n" + envelope_digest + "\n" + witnessed_at + "\n" + witness_seq + "\n" + node_fp + "\n" + algorithm`.
pub fn witness_payload(
    envelope_digest: &str,
    witnessed_at: &str,
    witness_seq: u64,
    node_fingerprint: &Fingerprint,
    algorithm: KeyAlgorithm,
) -> Vec<u8> {
    format!(
        "{WITNESS_PAYLOAD_DOMAIN}\n{envelope_digest}\n{witnessed_at}\n{witness_seq}\n{}\n{}",
        node_fingerprint.to_hex(),
        algorithm.tag()
    )
    .into_bytes()
}

/// Build a witness stamp line:
/// `<prefix> ryeos:witness:<witnessed_at>:<witness_seq>:<envelope_digest>:<algorithm>:<sig_b64>:<node_fp> <suffix?>`.
/// The result has no trailing newline. Nothing is persisted here.
pub fn sign_witness(
    envelope_digest: &str,
    witnessed_at: &str,
    witness_seq: u64,
    node_key: &Ed25519SigningKey,
    prefix: &str,
    suffix: Option<&str>,
) -> String {
    let public = node_key.public_key();
    let fingerprint = public.fingerprint();
    let algorithm = public.algorithm();
    let payload = witness_payload(
        envelope_digest,
        witnessed_at,
        witness_seq,
        &fingerprint,
        algorithm,
    );
    let tagged = TaggedSignature {
        algorithm,
        signature: node_key.sign(&payload),
    }
    .to_tagged_string();
    let fp = fingerprint.to_hex();
    let body = format!(
        "{prefix} {WITNESS_PREFIX}{witnessed_at}:{witness_seq}:{envelope_digest}:{tagged}:{fp}"
    );
    match suffix {
        Some(s) => format!("{body} {s}"),
        None => body,
    }
}

/// Parse a witness stamp line.
pub fn parse_witness_line(
    line: &str,
    prefix: &str,
    suffix: Option<&str>,
) -> Result<WitnessHeader, SignatureEnvelopeError> {
    let after_prefix = line
        .trim()
        .strip_prefix(prefix)
        .ok_or(SignatureEnvelopeError::NotASignatureLine)?
        .trim_start();
    let payload = after_prefix
        .strip_prefix(WITNESS_PREFIX)
        .ok_or(SignatureEnvelopeError::NotASignatureLine)?;
    let payload = match suffix {
        Some(s) => payload
            .trim_end()
            .strip_suffix(s)
            .ok_or(SignatureEnvelopeError::Malformed)?
            .trim_end(),
        None => payload.trim_end(),
    };
    // Right to left: fp hex, sig_b64, algorithm, envelope_digest, witness_seq,
    // then the rest is `witnessed_at`.
    let parts: Vec<&str> = payload.rsplitn(6, ':').collect();
    if parts.len() != 6 || parts.iter().any(|part| part.is_empty()) {
        return Err(SignatureEnvelopeError::Malformed);
    }
    let witness_seq = parts[4]
        .parse::<u64>()
        .map_err(|_| SignatureEnvelopeError::Malformed)?;
    let node_fingerprint =
        Fingerprint::parse(parts[0]).map_err(|_| SignatureEnvelopeError::Malformed)?;
    let signature = envelope_signature(parts[2], parts[1])?;
    Ok(WitnessHeader {
        witnessed_at: parts[5].to_string(),
        witness_seq,
        envelope_digest: parts[3].to_string(),
        signature,
        node_fingerprint,
    })
}

/// Verify a witness stamp against the node's key. The key must fingerprint to
/// the stamp's node fingerprint and its algorithm must equal the stamp's.
pub fn verify_witness(header: &WitnessHeader, node_key: &PublicKey) -> bool {
    if header.node_fingerprint != node_key.fingerprint() {
        return false;
    }
    let payload = witness_payload(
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
