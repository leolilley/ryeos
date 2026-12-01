use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

/// Canonical prefix for the Ed25519 signature envelope.
///
/// Every signed item carries this marker so the loader can distinguish
/// signature lines from body content. Changing this value invalidates
/// all existing signatures — only change between major versions.
pub const SIGNATURE_PREFIX: &str = "ryeos:signed:";

#[derive(Debug, Clone)]
pub struct SignatureHeader {
    pub timestamp: String,
    pub content_hash: String,
    pub signature_b64: String,
    pub signer_fingerprint: String,
}

pub fn compute_fingerprint(key: &VerifyingKey) -> String {
    let hash = Sha256::digest(key.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in hash.iter() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub fn content_hash(content: &str) -> String {
    crate::cas::sha256_hex(content.as_bytes())
}

/// Like [`sign_content`] but takes the signed-at timestamp explicitly,
/// for byte-deterministic test fixtures and snapshot golden files.
///
/// Production code paths should keep using [`sign_content`] which fills
/// in `iso8601_now()`. Only test support and reproducible-build tools
/// should call this.
pub fn sign_content_at(
    body: &str,
    signing_key: &SigningKey,
    prefix: &str,
    suffix: Option<&str>,
    signed_at: &str,
) -> String {
    sign_content_at_with_options(body, signing_key, prefix, suffix, signed_at, false)
}

pub fn sign_content_at_with_options(
    body: &str,
    signing_key: &SigningKey,
    prefix: &str,
    suffix: Option<&str>,
    signed_at: &str,
    after_shebang: bool,
) -> String {
    let (shebang, rest) = split_shebang_body(body, after_shebang);
    let newline = preferred_newline(body);
    // The signature covers every byte of the file except its own line, so a
    // shebang is signed like the rest of the body; `after_shebang` decides
    // only where the signature line sits.
    let signed_content = match shebang {
        Some(shebang) => format!("{shebang}{newline}{rest}"),
        None => rest.to_owned(),
    };
    let hash = content_hash(&signed_content);
    let signature: ed25519_dalek::Signature = signing_key.sign(hash.as_bytes());
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
    let fp = compute_fingerprint(&signing_key.verifying_key());

    let sig_line = match suffix {
        Some(s) => format!("{prefix} {SIGNATURE_PREFIX}{signed_at}:{hash}:{sig_b64}:{fp} {s}"),
        None => format!("{prefix} {SIGNATURE_PREFIX}{signed_at}:{hash}:{sig_b64}:{fp}"),
    };

    match shebang {
        Some(shebang) => format!("{shebang}{newline}{sig_line}{newline}{rest}"),
        None => format!("{sig_line}{newline}{rest}"),
    }
}

pub fn sign_content(
    body: &str,
    signing_key: &SigningKey,
    prefix: &str,
    suffix: Option<&str>,
) -> String {
    sign_content_with_options(body, signing_key, prefix, suffix, false)
}

struct FixedSignedAt {
    bytes: [u8; 32],
    used: usize,
}
impl std::fmt::Write for FixedSignedAt {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        if text.len() > self.bytes.len().saturating_sub(self.used) {
            return Err(std::fmt::Error);
        }
        self.bytes[self.used..self.used + text.len()].copy_from_slice(text.as_bytes());
        self.used += text.len();
        Ok(())
    }
}
fn fixed_hex_digest(input: &[u8]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(input);
    let mut output = [0; 64];
    for (index, byte) in digest.iter().copied().enumerate() {
        output[index * 2] = HEX[(byte >> 4) as usize];
        output[index * 2 + 1] = HEX[(byte & 15) as usize];
    }
    output
}
/// Sign with the ordinary production timestamp only when the complete output
/// fits the caller's byte ceiling. This checks the exact envelope dimensions
/// before computing a signature; it does not supply signing authority or fund
/// the body, cryptographic work, or returned storage.
pub fn sign_content_bounded(
    body: &str,
    signing_key: &SigningKey,
    prefix: &str,
    suffix: Option<&str>,
    maximum_bytes: usize,
) -> Result<String, &'static str> {
    let newline = preferred_newline(body);
    let mut signed_at = FixedSignedAt {
        bytes: [0; 32],
        used: 0,
    };
    crate::time::iso8601_now_into(&mut signed_at)
        .map_err(|_| "signature timestamp exceeds fixed storage")?;
    // Same envelope as sign_content_at_with_options with after_shebang=false:
    // prefix + space + marker + timestamp + three colons + SHA256 hex (64)
    // + Ed25519 base64 (88) + fingerprint hex (64) + optional suffix + newline.
    let envelope = prefix
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(SIGNATURE_PREFIX.len()))
        .and_then(|n| n.checked_add(signed_at.used))
        .and_then(|n| n.checked_add(3 + 64 + 88 + 64))
        .and_then(|n| n.checked_add(newline.len()))
        .and_then(|n| match suffix {
            Some(s) => n.checked_add(1)?.checked_add(s.len()),
            None => Some(n),
        })
        .ok_or("signature envelope size overflow")?;
    let expected = body
        .len()
        .checked_add(envelope)
        .ok_or("signed content size overflow")?;
    if expected > maximum_bytes {
        return Err("signed content exceeds byte ceiling");
    }
    std::alloc::Layout::array::<u8>(expected).map_err(|_| "signed output layout overflow")?;
    // Exactly one output allocation. All hash/signature/header temporaries are
    // fixed stack arrays; no format!/String or growing base64 buffer is used.
    let mut output = Box::<[u8]>::new_uninit_slice(expected);
    for slot in output.iter_mut() {
        slot.write(0);
    }
    // SAFETY: every output byte was initialized above; only bounded slices are
    // written below, and the final String checks the complete UTF-8 encoding.
    let mut output = unsafe { output.assume_init() };
    let hash = fixed_hex_digest(body.as_bytes());
    let signature = signing_key.sign(&hash);
    let mut encoded = [0; 88];
    let encoded_len = base64::engine::general_purpose::STANDARD
        .encode_slice(signature.to_bytes(), &mut encoded)
        .map_err(|_| "signature base64 exceeds fixed storage")?;
    if encoded_len != encoded.len() {
        return Err("signature base64 length changed");
    }
    let fingerprint = fixed_hex_digest(signing_key.verifying_key().as_bytes());
    let mut used = 0;
    let mut append = |bytes: &[u8]| -> Result<(), &'static str> {
        if bytes.len() > output.len().saturating_sub(used) {
            return Err("signature envelope exceeds checked dimensions");
        }
        output[used..used + bytes.len()].copy_from_slice(bytes);
        used += bytes.len();
        Ok(())
    };
    for part in [
        prefix.as_bytes(),
        b" ",
        SIGNATURE_PREFIX.as_bytes(),
        &signed_at.bytes[..signed_at.used],
        b":",
        &hash,
        b":",
        &encoded,
        b":",
        &fingerprint,
    ] {
        append(part)?;
    }
    if let Some(suffix) = suffix {
        append(b" ")?;
        append(suffix.as_bytes())?;
    }
    append(newline.as_bytes())?;
    append(body.as_bytes())?;
    if used != expected {
        return Err("signature envelope differs from checked dimensions");
    }
    String::from_utf8(output.into_vec()).map_err(|_| "signed content is not UTF-8")
}

pub fn sign_content_with_options(
    body: &str,
    signing_key: &SigningKey,
    prefix: &str,
    suffix: Option<&str>,
    after_shebang: bool,
) -> String {
    sign_content_at_with_options(
        body,
        signing_key,
        prefix,
        suffix,
        &crate::time::iso8601_now(),
        after_shebang,
    )
}

fn split_shebang_body(body: &str, after_shebang: bool) -> (Option<&str>, &str) {
    if !after_shebang || !body.starts_with("#!") {
        return (None, body);
    }
    match body.find('\n') {
        Some(idx) => {
            let shebang_end = if idx > 0 && body.as_bytes()[idx - 1] == b'\r' {
                idx - 1
            } else {
                idx
            };
            (Some(&body[..shebang_end]), &body[idx + 1..])
        }
        None => (Some(body), ""),
    }
}

fn preferred_newline(content: &str) -> &'static str {
    match content.find('\n') {
        Some(index) if index > 0 && content.as_bytes()[index - 1] == b'\r' => "\r\n",
        _ => "\n",
    }
}

pub fn parse_signature_line(
    line: &str,
    prefix: &str,
    suffix: Option<&str>,
) -> Option<SignatureHeader> {
    let trimmed = line.trim();

    let after_prefix = trimmed.strip_prefix(prefix)?.trim_start();

    let payload_area = after_prefix.strip_prefix(SIGNATURE_PREFIX)?;

    let payload = match suffix {
        Some(s) => payload_area.trim_end().strip_suffix(s)?.trim_end(),
        None => payload_area.trim_end(),
    };

    let parts: Vec<&str> = payload.rsplitn(4, ':').collect();
    if parts.len() != 4 {
        return None;
    }

    Some(SignatureHeader {
        timestamp: parts[3].to_string(),
        content_hash: parts[2].to_string(),
        signature_b64: parts[1].to_string(),
        signer_fingerprint: parts[0].to_string(),
    })
}

pub fn strip_signature_lines(content: &str) -> String {
    let mut result = String::with_capacity(content.len());
    for segment in content.split_inclusive('\n') {
        let line = segment
            .strip_suffix('\n')
            .unwrap_or(segment)
            .strip_suffix('\r')
            .unwrap_or_else(|| segment.strip_suffix('\n').unwrap_or(segment));
        if !line.contains(SIGNATURE_PREFIX) {
            result.push_str(segment);
        }
    }
    result
}

/// Envelope-aware variant of [`strip_signature_lines`].
///
/// Only strips signature lines whose comment envelope matches the
/// supplied `prefix` (and `suffix`, when present). Lines containing the
/// `ryeos:signed:` marker but wrapped in a *different* envelope (e.g. a
/// `# ryeos:signed:...` comment in the body of a markdown file whose
/// envelope is `<!-- ... -->`) are left intact.
///
/// This is the version every parser dispatcher should use: each kind
/// declares its own envelope, and only that envelope's signature line
/// is part of the bootstrap layer to strip before parsing.
pub fn strip_signature_lines_with_envelope(
    content: &str,
    prefix: &str,
    suffix: Option<&str>,
) -> String {
    let mut result = String::with_capacity(content.len());
    for segment in content.split_inclusive('\n') {
        let line = segment
            .strip_suffix('\n')
            .unwrap_or(segment)
            .strip_suffix('\r')
            .unwrap_or_else(|| segment.strip_suffix('\n').unwrap_or(segment));
        if !is_signature_line(line, prefix, suffix) {
            result.push_str(segment);
        }
    }
    result
}

/// Remove the one signature envelope position accepted by item resolution and
/// return the exact remaining source bytes, including line terminators. A
/// signature-shaped line anywhere else is refused rather than silently
/// deleting authored body content.
pub fn strip_canonical_signature_with_envelope(
    content: &str,
    prefix: &str,
    suffix: Option<&str>,
    after_shebang: bool,
) -> anyhow::Result<(String, Option<SignatureHeader>)> {
    // Observe canonical positions without allocating a line table or a list of
    // permitted indices. Iteration preserves str::lines()'s CRLF behavior.
    let has_shebang = after_shebang
        && content
            .lines()
            .next()
            .is_some_and(|line| line.starts_with("#!"));
    let mut header = None;
    for (index, line) in content.lines().enumerate() {
        if is_signature_line(line, prefix, suffix) {
            let parsed = parse_signature_line(line, prefix, suffix)
                .ok_or_else(|| anyhow::anyhow!("item contains a malformed signature envelope"))?;
            if index != 0 && !(has_shebang && index == 1) {
                anyhow::bail!("item contains a signature envelope outside its canonical position");
            }
            if header.replace(parsed).is_some() {
                anyhow::bail!("item contains more than one signature envelope");
            }
        }
    }
    Ok((
        strip_signature_lines_with_envelope(content, prefix, suffix),
        header,
    ))
}

/// Authenticate a required leading envelope and borrow its exact body. This
/// non-shebang contract uses the same prefix/suffix parsing and signature-shaped
/// line refusals as canonical item resolution. No body/header scratch allocation
/// is needed. Caller-owned input, work and cryptography still need funding.
pub fn verified_leading_body<'a>(
    content: &'a str,
    prefix: &str,
    suffix: Option<&str>,
    verifying_key: &VerifyingKey,
    expected_fingerprint: &str,
) -> anyhow::Result<&'a str> {
    let (line, body) = content.split_once('\n').unwrap_or((content, ""));
    anyhow::ensure!(
        !body
            .lines()
            .any(|line| is_signature_line(line, prefix, suffix)),
        "item contains a signature envelope outside its canonical position"
    );
    let payload = line
        .trim()
        .strip_prefix(prefix)
        .map(str::trim_start)
        .and_then(|line| line.strip_prefix(SIGNATURE_PREFIX))
        .ok_or_else(|| {
            anyhow::anyhow!("required leading signature envelope absent or malformed")
        })?;
    let payload = match suffix {
        Some(suffix) => payload
            .trim_end()
            .strip_suffix(suffix)
            .map(str::trim_end)
            .ok_or_else(|| anyhow::anyhow!("required signature suffix absent"))?,
        None => payload.trim_end(),
    };
    let mut fields = payload.rsplitn(4, ':');
    let fingerprint = fields.next().unwrap_or("");
    let signature = fields.next().unwrap_or("");
    let hash = fields.next().unwrap_or("");
    anyhow::ensure!(
        fields.next().is_some(),
        "malformed leading signature fields"
    );
    anyhow::ensure!(
        is_valid_signature_for(
            hash,
            signature,
            fingerprint,
            body,
            verifying_key,
            expected_fingerprint
        ),
        "invalid leading signature"
    );
    Ok(body)
}

pub fn verify_signature(
    content_hash: &str,
    signature_b64: &str,
    verifying_key: &VerifyingKey,
) -> bool {
    // Ed25519 signatures decode to exactly 64 bytes. Base64 decode_slice may
    // conservatively require 66 slots for an 88-character padded encoding;
    // retain that fixed scratch on the stack rather than allocating a Vec.
    // Keep the accepted standard/URL-safe forms and their existing order.
    let mut bytes = [0u8; 66];
    let decoded = base64::engine::general_purpose::STANDARD
        .decode_slice(signature_b64, &mut bytes)
        .or_else(|_| {
            let stripped = signature_b64.trim_end_matches('=');
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode_slice(stripped, &mut bytes)
        })
        .or_else(|_| {
            base64::engine::general_purpose::URL_SAFE.decode_slice(signature_b64, &mut bytes)
        });
    match decoded {
        Ok(64) => match ed25519_dalek::Signature::from_slice(&bytes[..64]) {
            Ok(sig) => verifying_key.verify(content_hash.as_bytes(), &sig).is_ok(),
            Err(_) => false,
        },
        _ => false,
    }
}

/// Check whether a parsed signature's components represent a valid
/// signature for the given body content and signer.
///
/// Returns `true` only when all three conditions hold:
///   1. `content_hash` matches `content_hash(body)`,
///   2. `signer_fingerprint` matches `expected_fingerprint`, and
///   3. `signature_b64` verifies against the hash with `verifying_key`.
///
/// This accepts raw field values so it works with both
/// `lillux::signature::SignatureHeader` and
/// `ryeos_engine::contracts::SignatureHeader` (which have the same
/// fields but are distinct types).
///
/// This is the single canonical validity check used by all idempotent
/// signing paths (operator sign, bundle sign, and publish).
pub fn is_valid_signature_for(
    header_hash: &str,
    signature_b64: &str,
    signer_fingerprint: &str,
    body: &str,
    verifying_key: &VerifyingKey,
    expected_fingerprint: &str,
) -> bool {
    // SHA256's canonical lowercase representation is exactly 64 ASCII bytes;
    // retain it on the stack rather than allocating a verification-only String.
    let expected_hash = fixed_hex_digest(body.as_bytes());
    if header_hash.as_bytes() != expected_hash.as_slice() {
        return false;
    }
    if signer_fingerprint != expected_fingerprint {
        return false;
    }
    verify_signature(header_hash, signature_b64, verifying_key)
}

pub fn content_hash_after_signature(
    content: &str,
    prefix: &str,
    suffix: Option<&str>,
    after_shebang: bool,
) -> Option<String> {
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return None;
    }

    let candidates: Vec<usize> =
        if after_shebang && lines.first().is_some_and(|line| line.starts_with("#!")) {
            let mut c = Vec::new();
            if lines.len() > 1 {
                c.push(1);
            }
            c.push(0);
            c
        } else {
            vec![0]
        };

    for idx in candidates {
        if is_signature_line(lines[idx], prefix, suffix) {
            let mut line_start = 0;
            let mut offset = 0;
            for (position, line) in lines.iter().take(idx + 1).enumerate() {
                if position == idx {
                    line_start = offset;
                }
                offset += line.len();
                let pos = offset;
                if pos < content.len() {
                    let byte = content.as_bytes()[pos];
                    if byte == b'\n' {
                        offset += 1;
                    } else if byte == b'\r' {
                        offset += 1;
                        if offset < content.len() && content.as_bytes()[offset] == b'\n' {
                            offset += 1;
                        }
                    }
                }
            }
            // Signed content is the whole file without its signature line:
            // a shebang above the line is covered like the body below it.
            let mut signed = Vec::with_capacity(content.len() - (offset - line_start));
            signed.extend_from_slice(&content.as_bytes()[..line_start]);
            signed.extend_from_slice(&content.as_bytes()[offset..]);
            return Some(crate::cas::sha256_hex(&signed));
        }
    }

    None
}

fn is_signature_line(line: &str, prefix: &str, suffix: Option<&str>) -> bool {
    let trimmed = line.trim();
    let after_prefix = match trimmed.strip_prefix(prefix) {
        Some(s) => s.trim_start(),
        None => return false,
    };

    let payload_area = match suffix {
        Some(s) => after_prefix
            .trim_end()
            .strip_suffix(s)
            .map(str::trim_end)
            .unwrap_or_else(|| after_prefix.trim_end()),
        None => after_prefix.trim_end(),
    };

    payload_area.starts_with(SIGNATURE_PREFIX)
        || payload_area == "ryeos:signed"
        || payload_area.starts_with("ryeos:signed ")
}

// ── v2 envelope ──────────────────────────────────────────────────────────
//
// A v2 line is `<prefix> ryeos:signed:v2:<signed_at>:<content_hash>:<sig_b64>:<fp> <suffix?>`.
// The signature covers a domain-separated payload (see [`signed_payload_v2`])
// rather than the bare content hash, so the same bytes signed for one purpose
// cannot be replayed as another, and the signer fingerprint and `signed_at`
// claim are bound into the signed bytes. The domain is not written on the
// line: the verifier states which domain it expects.

/// Marker that opens a v2 signature line's payload area.
pub const SIGNATURE_PREFIX_V2: &str = "ryeos:signed:v2:";

/// Marker that opens a witness stamp line's payload area.
pub const WITNESS_PREFIX_V2: &str = "ryeos:witness:v2:";

const SIGNED_PAYLOAD_V2_HEADER: &str = "ryeos-signed-v2";
const SIGNED_PAYLOAD_V2_ALGORITHM: &str = "ed25519-sha256";
const WITNESS_PAYLOAD_V2_HEADER: &str = "ryeos-witness-v2";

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

/// Typed refusal from the v2 envelope readers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureEnvelopeError {
    /// The line is signed with the pre-v2 envelope. There is no fallback reader.
    V1,
    /// The line carries the signature marker but its fields are malformed.
    Malformed,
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
            SignatureEnvelopeError::V1 => "signature_envelope_v1",
            SignatureEnvelopeError::Malformed => "signature_envelope_malformed",
            SignatureEnvelopeError::NotASignatureLine => "signature_envelope_absent",
            SignatureEnvelopeError::OutOfPosition => "signature_envelope_out_of_position",
            SignatureEnvelopeError::Duplicate => "signature_envelope_duplicate",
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

/// Fields of a parsed v2 signature line. `signed_at` is the signer's claim:
/// it is covered by the signature but is not independently attested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureHeaderV2 {
    pub signed_at: String,
    pub content_hash: String,
    pub signature_b64: String,
    pub signer_fingerprint: String,
}

/// The exact bytes a v2 signature covers:
/// `"ryeos-signed-v2\n" + domain + "\n" + signed_at + "\n" + content_hash + "\n" + fp + "\n" + "ed25519-sha256"`.
pub fn signed_payload_v2(
    domain: Domain,
    signed_at: &str,
    content_hash: &str,
    signer_fingerprint: &str,
) -> Vec<u8> {
    format!(
        "{SIGNED_PAYLOAD_V2_HEADER}\n{}\n{signed_at}\n{content_hash}\n{signer_fingerprint}\n{SIGNED_PAYLOAD_V2_ALGORITHM}",
        domain.as_str()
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
) -> String {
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
) -> String {
    let (shebang, rest) = split_shebang_body(body, after_shebang);
    let newline = preferred_newline(body);
    // As in v1, the signature covers every byte except its own line; a
    // shebang is signed like the rest, and `after_shebang` only places the line.
    let signed_content = match shebang {
        Some(shebang) => format!("{shebang}{newline}{rest}"),
        None => rest.to_owned(),
    };
    let hash = content_hash(&signed_content);
    let fp = compute_fingerprint(&signing_key.verifying_key());
    let payload = signed_payload_v2(domain, signed_at, &hash, &fp);
    let signature: ed25519_dalek::Signature = signing_key.sign(&payload);
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());

    let sig_line = match suffix {
        Some(s) => {
            format!("{prefix} {SIGNATURE_PREFIX_V2}{signed_at}:{hash}:{sig_b64}:{fp} {s}")
        }
        None => format!("{prefix} {SIGNATURE_PREFIX_V2}{signed_at}:{hash}:{sig_b64}:{fp}"),
    };

    match shebang {
        Some(shebang) => format!("{shebang}{newline}{sig_line}{newline}{rest}"),
        None => format!("{sig_line}{newline}{rest}"),
    }
}

pub fn sign_content_v2(
    body: &str,
    domain: Domain,
    signing_key: &SigningKey,
    prefix: &str,
    suffix: Option<&str>,
) -> String {
    sign_content_v2_with_options(body, domain, signing_key, prefix, suffix, false)
}

pub fn sign_content_v2_with_options(
    body: &str,
    domain: Domain,
    signing_key: &SigningKey,
    prefix: &str,
    suffix: Option<&str>,
    after_shebang: bool,
) -> String {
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

/// Parse one v2 signature line. A v1 line is refused with
/// [`SignatureEnvelopeError::V1`]; a line without the signature marker is
/// [`SignatureEnvelopeError::NotASignatureLine`].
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
    let parts: Vec<&str> = payload.rsplitn(4, ':').collect();
    if parts.len() != 4 || parts.iter().any(|part| part.is_empty()) {
        return Err(SignatureEnvelopeError::Malformed);
    }
    Ok(SignatureHeaderV2 {
        signed_at: parts[3].to_string(),
        content_hash: parts[2].to_string(),
        signature_b64: parts[1].to_string(),
        signer_fingerprint: parts[0].to_string(),
    })
}

/// v2 counterpart of [`strip_canonical_signature_with_envelope`]: remove the one
/// accepted signature line and return the exact remaining bytes and the parsed
/// header. A v1 line is refused with [`SignatureEnvelopeError::V1`].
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

fn decode_signature_b64(signature_b64: &str) -> Option<ed25519_dalek::Signature> {
    let mut bytes = [0u8; 66];
    let decoded = base64::engine::general_purpose::STANDARD
        .decode_slice(signature_b64, &mut bytes)
        .or_else(|_| {
            let stripped = signature_b64.trim_end_matches('=');
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode_slice(stripped, &mut bytes)
        })
        .or_else(|_| {
            base64::engine::general_purpose::URL_SAFE.decode_slice(signature_b64, &mut bytes)
        });
    match decoded {
        Ok(64) => ed25519_dalek::Signature::from_slice(&bytes[..64]).ok(),
        _ => None,
    }
}

/// Verify a v2 signature over its payload under the expected `domain`.
pub fn verify_signature_v2(
    domain: Domain,
    signed_at: &str,
    content_hash: &str,
    signature_b64: &str,
    signer_fingerprint: &str,
    verifying_key: &VerifyingKey,
) -> bool {
    let Some(signature) = decode_signature_b64(signature_b64) else {
        return false;
    };
    let payload = signed_payload_v2(domain, signed_at, content_hash, signer_fingerprint);
    verifying_key.verify(&payload, &signature).is_ok()
}

/// The single v2 validity check. True only when the header's content hash
/// matches `body`, `verifying_key` hashes to the header's fingerprint, and the
/// signature verifies under `domain`.
pub fn is_valid_signature_v2_for(
    domain: Domain,
    header: &SignatureHeaderV2,
    body: &str,
    verifying_key: &VerifyingKey,
) -> bool {
    let expected_hash = fixed_hex_digest(body.as_bytes());
    if header.content_hash.as_bytes() != expected_hash.as_slice() {
        return false;
    }
    if header.signer_fingerprint != compute_fingerprint(verifying_key) {
        return false;
    }
    verify_signature_v2(
        domain,
        &header.signed_at,
        &header.content_hash,
        &header.signature_b64,
        &header.signer_fingerprint,
        verifying_key,
    )
}

/// Like [`is_valid_signature_v2_for`] but resolves the key from the header's
/// fingerprint. A fingerprint the lookup does not know is a failure.
pub fn is_valid_signature_v2_with_lookup(
    domain: Domain,
    header: &SignatureHeaderV2,
    body: &str,
    lookup: impl FnOnce(&str) -> Option<VerifyingKey>,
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
    pub signature_b64: String,
    pub node_fingerprint: String,
}

/// The exact bytes a witness stamp covers:
/// `"ryeos-witness-v2\n" + envelope_digest + "\n" + witnessed_at + "\n" + witness_seq + "\n" + node_fp`.
pub fn witness_payload_v2(
    envelope_digest: &str,
    witnessed_at: &str,
    witness_seq: u64,
    node_fingerprint: &str,
) -> Vec<u8> {
    format!(
        "{WITNESS_PAYLOAD_V2_HEADER}\n{envelope_digest}\n{witnessed_at}\n{witness_seq}\n{node_fingerprint}"
    )
    .into_bytes()
}

/// Build a witness stamp line:
/// `<prefix> ryeos:witness:v2:<witnessed_at>:<witness_seq>:<envelope_digest>:<sig_b64>:<node_fp> <suffix?>`.
/// The result has no trailing newline. Nothing is persisted here.
pub fn sign_witness_v2(
    envelope_digest: &str,
    witnessed_at: &str,
    witness_seq: u64,
    node_key: &SigningKey,
    prefix: &str,
    suffix: Option<&str>,
) -> String {
    let fp = compute_fingerprint(&node_key.verifying_key());
    let payload = witness_payload_v2(envelope_digest, witnessed_at, witness_seq, &fp);
    let signature: ed25519_dalek::Signature = node_key.sign(&payload);
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
    let body = format!(
        "{prefix} {WITNESS_PREFIX_V2}{witnessed_at}:{witness_seq}:{envelope_digest}:{sig_b64}:{fp}"
    );
    match suffix {
        Some(s) => format!("{body} {s}"),
        None => body,
    }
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
    let parts: Vec<&str> = payload.rsplitn(5, ':').collect();
    if parts.len() != 5 || parts.iter().any(|part| part.is_empty()) {
        return Err(SignatureEnvelopeError::Malformed);
    }
    let witness_seq = parts[3]
        .parse::<u64>()
        .map_err(|_| SignatureEnvelopeError::Malformed)?;
    Ok(WitnessHeaderV2 {
        witnessed_at: parts[4].to_string(),
        witness_seq,
        envelope_digest: parts[2].to_string(),
        signature_b64: parts[1].to_string(),
        node_fingerprint: parts[0].to_string(),
    })
}

/// Verify a witness stamp against the node's verifying key. The key must hash
/// to the stamp's node fingerprint.
pub fn verify_witness_v2(header: &WitnessHeaderV2, node_key: &VerifyingKey) -> bool {
    if header.node_fingerprint != compute_fingerprint(node_key) {
        return false;
    }
    let Some(signature) = decode_signature_b64(&header.signature_b64) else {
        return false;
    };
    let payload = witness_payload_v2(
        &header.envelope_digest,
        &header.witnessed_at,
        header.witness_seq,
        &header.node_fingerprint,
    );
    node_key.verify(&payload, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leading_verification_borrows_exact_body_and_refuses_embedded_envelopes() {
        let key = SigningKey::from_bytes(&[42u8; 32]);
        let fingerprint = compute_fingerprint(&key.verifying_key());
        for body in ["{\"text\":\"é\"}", "first\r\nsecond\r\n"] {
            let signed = sign_content(body, &key, "#", None);
            let borrowed =
                verified_leading_body(&signed, "#", None, &key.verifying_key(), &fingerprint)
                    .unwrap();
            assert_eq!(borrowed, body);
            assert_eq!(
                borrowed.as_ptr(),
                signed[signed.find('\n').unwrap() + 1..].as_ptr()
            );
        }
        // Even an authentically signed body cannot move another envelope into
        // body content. Preserve canonical resolution's refusal, not stripping.
        let embedded = sign_content("text\n# ryeos:signed malformed\n", &key, "#", None);
        assert!(
            verified_leading_body(&embedded, "#", None, &key.verifying_key(), &fingerprint)
                .is_err()
        );
        let valid = sign_content("payload", &key, "#", None);
        assert!(
            verified_leading_body(&valid, "#", None, &key.verifying_key(), &"0".repeat(64))
                .is_err()
        );
    }

    #[test]
    fn bounded_signature_preserves_verified_envelopes_at_exact_limit() {
        let key = SigningKey::from_bytes(&[42u8; 32]);
        for (body, prefix, suffix) in [
            ("{\"claim\":\"é\"}", "#", None),
            ("line one\r\nline two\r\n", "<!--", Some("-->")),
        ] {
            let ordinary = sign_content(body, &key, prefix, suffix);
            let signed = sign_content_bounded(body, &key, prefix, suffix, ordinary.len()).unwrap();
            assert_eq!(signed.len(), ordinary.len());
            let (decoded, header) =
                strip_canonical_signature_with_envelope(&signed, prefix, suffix, false).unwrap();
            let header = header.unwrap();
            assert_eq!(decoded, body);
            assert!(is_valid_signature_for(
                &header.content_hash,
                &header.signature_b64,
                &header.signer_fingerprint,
                &decoded,
                &key.verifying_key(),
                &compute_fingerprint(&key.verifying_key())
            ));
            assert!(sign_content_bounded(body, &key, prefix, suffix, ordinary.len() - 1).is_err());
        }
    }

    #[test]
    fn sign_and_parse_round_trip() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let body = "print('hello')\n";
        let signed = sign_content(body, &sk, "#", None);
        let first_line = signed.lines().next().unwrap();
        let header = parse_signature_line(first_line, "#", None).unwrap();
        assert_eq!(header.content_hash, content_hash(body));
        assert_eq!(
            header.signer_fingerprint,
            compute_fingerprint(&sk.verifying_key())
        );
    }

    #[test]
    fn sign_with_html_envelope() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let body = "# Hello\n";
        let signed = sign_content(body, &sk, "<!--", Some("-->"));
        let first_line = signed.lines().next().unwrap();
        assert!(first_line.starts_with("<!-- ryeos:signed:"));
        assert!(first_line.ends_with("-->"));
        let header = parse_signature_line(first_line, "<!--", Some("-->")).unwrap();
        assert_eq!(header.content_hash, content_hash(body));
    }

    #[test]
    fn sign_with_shebang_keeps_shebang_first() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let body = "#!/usr/bin/env python3\n# ryeos-tool:\n#   category: example\n";
        let signed =
            sign_content_at_with_options(body, &sk, "#", None, "2026-01-01T00:00:00Z", true);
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
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let body = "#!/usr/bin/env python3\nprint('hello')\n";
        let signed =
            sign_content_at_with_options(body, &sk, "#", None, "2026-01-01T00:00:00Z", true);
        let header = parse_signature_line(signed.lines().nth(1).unwrap(), "#", None).unwrap();
        let edited = signed.replacen("#!/usr/bin/env python3", "#!/bin/sh", 1);
        assert_ne!(
            content_hash_after_signature(&edited, "#", None, true).unwrap(),
            header.content_hash
        );
    }

    #[test]
    fn sign_without_after_shebang_keeps_existing_first_line_behavior() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let body = "#!/usr/bin/env python3\nprint('hello')\n";
        let signed =
            sign_content_at_with_options(body, &sk, "#", None, "2026-01-01T00:00:00Z", false);
        let mut lines = signed.lines();
        assert!(lines.next().unwrap().starts_with("# ryeos:signed:"));
        assert_eq!(lines.next().unwrap(), "#!/usr/bin/env python3");
    }

    #[test]
    fn strip_signature_lines_removes_signed_lines() {
        let content = "# ryeos:signed:2026-04-10T00:00:00Z:abc:sig:fp\nprint('hello')\n";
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
        let sk = SigningKey::from_bytes(&[7_u8; 32]);
        let crlf = "name: fixture\r\nvalue: one\r\n";
        let signed = sign_content_at(crlf, &sk, "#", None, "2026-01-01T00:00:00Z");
        let (body, header) =
            strip_canonical_signature_with_envelope(&signed, "#", None, false).unwrap();
        assert_eq!(body, crlf);
        assert_eq!(header.unwrap().content_hash, content_hash(crlf));
        assert!(signed.starts_with("# ryeos:signed:"));
        assert!(signed.contains("\r\nname: fixture\r\n"));
    }

    #[test]
    fn canonical_strip_refuses_signature_shaped_body_content() {
        let later = "name: fixture\n# ryeos:signed:2026-01-01T00:00:00Z:abc:sig:fp\n";
        assert!(strip_canonical_signature_with_envelope(later, "#", None, false).is_err());

        let malformed = "# ryeos:signed placeholder\nname: fixture\n";
        assert!(strip_canonical_signature_with_envelope(malformed, "#", None, false).is_err());
    }

    #[test]
    fn canonical_strip_accepts_only_the_post_shebang_position() {
        let sk = SigningKey::from_bytes(&[9_u8; 32]);
        let body = "#!/usr/bin/env python3\nprint('ok')\n";
        let signed =
            sign_content_at_with_options(body, &sk, "#", None, "2026-01-01T00:00:00Z", true);
        let (stripped, header) =
            strip_canonical_signature_with_envelope(&signed, "#", None, true).unwrap();
        assert_eq!(stripped, body);
        assert!(header.is_some());
    }

    #[test]
    fn parse_signature_line_stays_strict_for_malformed_placeholder() {
        assert!(parse_signature_line("# ryeos:signed placeholder", "#", None).is_none());
        assert!(
            parse_signature_line("<!-- ryeos:signed placeholder", "<!--", Some("-->")).is_none()
        );
    }

    #[test]
    fn compute_fingerprint_is_full_sha256_hex() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let fp = compute_fingerprint(&sk.verifying_key());
        assert_eq!(fp.len(), 64);
    }

    #[test]
    fn verify_signature_round_trip() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let body = "test content\n";
        let hash = content_hash(body);
        let sig: ed25519_dalek::Signature = sk.sign(hash.as_bytes());
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        assert!(verify_signature(&hash, &sig_b64, &sk.verifying_key()));
    }

    #[test]
    fn verify_signature_rejects_tampered() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let body = "test content\n";
        let hash = content_hash(body);
        let sig: ed25519_dalek::Signature = sk.sign(hash.as_bytes());
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        assert!(!verify_signature(
            "wrong_hash",
            &sig_b64,
            &sk.verifying_key()
        ));
    }

    #[test]
    fn content_hash_after_signature_finds_content() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let body = "body content\n";
        let signed = sign_content(body, &sk, "#", None);
        let hash = content_hash_after_signature(&signed, "#", None, false).unwrap();
        assert_eq!(hash, content_hash(body));
    }

    #[test]
    fn content_hash_after_signature_with_html_envelope() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let body = "markdown content\n";
        let signed = sign_content(body, &sk, "<!--", Some("-->"));
        let hash = content_hash_after_signature(&signed, "<!--", Some("-->"), false).unwrap();
        assert_eq!(hash, content_hash(body));
    }

    #[test]
    fn content_hash_after_signature_returns_none_when_absent() {
        assert!(content_hash_after_signature("no sig here", "#", None, false).is_none());
    }

    #[test]
    fn content_hash_after_signature_with_shebang() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let body = "actual content\n";
        let shebang = "#!/usr/bin/env python3\n";
        let sig_line = {
            let hash = content_hash(body);
            let sig: ed25519_dalek::Signature = sk.sign(hash.as_bytes());
            let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
            let fp = compute_fingerprint(&sk.verifying_key());
            format!("# ryeos:signed:2026-04-10T00:00:00Z:{hash}:{sig_b64}:{fp}")
        };
        let content = format!("{shebang}{sig_line}\n{body}");
        let hash = content_hash_after_signature(&content, "#", None, true).unwrap();
        assert_eq!(hash, content_hash(&format!("{shebang}{body}")));
    }

    #[test]
    fn content_hash_after_signature_rejects_line_two_without_shebang() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let body = "actual content\n";
        let sig_line = {
            let hash = content_hash(body);
            let sig: ed25519_dalek::Signature = sk.sign(hash.as_bytes());
            let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
            let fp = compute_fingerprint(&sk.verifying_key());
            format!("# ryeos:signed:2026-04-10T00:00:00Z:{hash}:{sig_b64}:{fp}")
        };
        let content = format!("not a shebang\n{sig_line}\n{body}");

        assert!(content_hash_after_signature(&content, "#", None, true).is_none());
    }

    #[test]
    fn strip_signature_lines_preserves_normal_lines() {
        let content = "# normal comment\ncode here\n";
        assert_eq!(strip_signature_lines(content), content);
    }

    #[test]
    fn sign_content_at_is_byte_deterministic() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let body = "deterministic body\n";
        let a = sign_content_at(body, &sk, "#", None, "2026-01-01T00:00:00Z");
        let b = sign_content_at(body, &sk, "#", None, "2026-01-01T00:00:00Z");
        assert_eq!(a, b, "same inputs must produce identical bytes");
    }

    // ── verify hardening: wrong key / truncated / non-base64 signature ──

    #[test]
    fn verify_signature_rejects_wrong_key() {
        // A signature made by one key must not verify against a different
        // key's verifying half — even for the same hash.
        let signer = SigningKey::from_bytes(&[1u8; 32]);
        let other = SigningKey::from_bytes(&[2u8; 32]);
        let hash = content_hash("payload\n");
        let sig: ed25519_dalek::Signature = signer.sign(hash.as_bytes());
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        assert!(!verify_signature(&hash, &sig_b64, &other.verifying_key()));
    }

    #[test]
    fn verify_signature_rejects_truncated_signature() {
        // A truncated envelope: the signature bytes are short of the
        // 64-byte Ed25519 length, so `Signature::from_slice` rejects them.
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let hash = content_hash("payload\n");
        let sig: ed25519_dalek::Signature = sk.sign(hash.as_bytes());
        let full = sig.to_bytes();
        let truncated = base64::engine::general_purpose::STANDARD.encode(&full[..63]);
        assert!(!verify_signature(&hash, &truncated, &sk.verifying_key()));
    }

    #[test]
    fn verify_signature_refuses_oversized_decoded_payloads() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let hash = content_hash("payload\n");
        // Exercise both wrong-size results within scratch and output overflow,
        // through every accepted encoding branch. No prefix may be accepted.
        for length in [65, 66, 67, 1024] {
            let payload = vec![0xa5; length];
            for engine in [
                base64::engine::general_purpose::STANDARD,
                base64::engine::general_purpose::URL_SAFE,
                base64::engine::general_purpose::URL_SAFE_NO_PAD,
            ] {
                assert!(!verify_signature(
                    &hash,
                    &engine.encode(&payload),
                    &sk.verifying_key()
                ));
            }
        }
    }

    #[test]
    fn verify_signature_rejects_non_base64_payload() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let hash = content_hash("payload\n");
        assert!(!verify_signature(
            &hash,
            "not*valid*base64",
            &sk.verifying_key()
        ));
    }

    #[test]
    fn verify_signature_accepts_urlsafe_nopad_encoding() {
        // The verifier falls back to URL-safe base64 with no padding, so a
        // signature encoded that way must still verify.
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let hash = content_hash("payload\n");
        let sig: ed25519_dalek::Signature = sk.sign(hash.as_bytes());
        let sig_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.to_bytes());
        assert!(verify_signature(&hash, &sig_url, &sk.verifying_key()));
    }

    // ── is_valid_signature_for: the canonical three-part validity check ──

    fn signed_triple(body: &str, sk: &SigningKey) -> (String, String, String) {
        let hash = content_hash(body);
        let sig: ed25519_dalek::Signature = sk.sign(hash.as_bytes());
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        let fp = compute_fingerprint(&sk.verifying_key());
        (hash, sig_b64, fp)
    }

    #[test]
    fn is_valid_signature_for_accepts_matching_triple() {
        let sk = SigningKey::from_bytes(&[3u8; 32]);
        let body = "authentic body\n";
        let (hash, sig_b64, fp) = signed_triple(body, &sk);
        assert!(is_valid_signature_for(
            &hash,
            &sig_b64,
            &fp,
            body,
            &sk.verifying_key(),
            &fp
        ));
    }

    #[test]
    fn is_valid_signature_for_rejects_tampered_body() {
        // Header signs the original body; verifying against a mutated body
        // fails at the content-hash comparison before any crypto check.
        let sk = SigningKey::from_bytes(&[3u8; 32]);
        let (hash, sig_b64, fp) = signed_triple("authentic body\n", &sk);
        assert!(!is_valid_signature_for(
            &hash,
            &sig_b64,
            &fp,
            "TAMPERED body\n",
            &sk.verifying_key(),
            &fp
        ));
    }

    #[test]
    fn is_valid_signature_for_rejects_wrong_fingerprint() {
        let sk = SigningKey::from_bytes(&[3u8; 32]);
        let body = "authentic body\n";
        let (hash, sig_b64, fp) = signed_triple(body, &sk);
        let bogus_fp = "0".repeat(64);
        assert!(!is_valid_signature_for(
            &hash,
            &sig_b64,
            &bogus_fp,
            body,
            &sk.verifying_key(),
            &fp
        ));
    }

    #[test]
    fn is_valid_signature_for_rejects_wrong_key() {
        // Hash and fingerprint fields are internally consistent, but the
        // verifying key belongs to a different signer, so the crypto check
        // is the sole gate that fails.
        let signer = SigningKey::from_bytes(&[3u8; 32]);
        let other = SigningKey::from_bytes(&[4u8; 32]);
        let body = "authentic body\n";
        let (hash, sig_b64, fp) = signed_triple(body, &signer);
        assert!(!is_valid_signature_for(
            &hash,
            &sig_b64,
            &fp,
            body,
            &other.verifying_key(),
            &fp
        ));
    }

    #[test]
    fn signed_document_tamper_detected_end_to_end() {
        // Parse a real signed document's header, then validate it against a
        // body whose content line was altered: detection must fire.
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let expected_fp = compute_fingerprint(&sk.verifying_key());
        let signed = sign_content("original line\n", &sk, "#", None);
        let header = parse_signature_line(signed.lines().next().unwrap(), "#", None).unwrap();

        assert!(
            is_valid_signature_for(
                &header.content_hash,
                &header.signature_b64,
                &header.signer_fingerprint,
                "original line\n",
                &sk.verifying_key(),
                &expected_fp,
            ),
            "untampered document must validate"
        );
        assert!(
            !is_valid_signature_for(
                &header.content_hash,
                &header.signature_b64,
                &header.signer_fingerprint,
                "tampered line\n",
                &sk.verifying_key(),
                &expected_fp,
            ),
            "post-signing body edit must be rejected"
        );
    }

    #[test]
    fn parse_signature_line_rejects_truncated_field_set() {
        // A signature line carrying fewer than the four required
        // colon-separated components (timestamp:hash:sig:fingerprint) is a
        // truncated envelope and must not parse into a header.
        let truncated = "# ryeos:signed:onlytwo:fields";
        assert!(parse_signature_line(truncated, "#", None).is_none());
    }

    // ── v2 envelope ──

    const V2_SEED: [u8; 32] = [42u8; 32];
    const V2_AT: &str = "2026-01-01T00:00:00Z";
    const V2_BODY: &str = "golden body\n";
    const V2_FP: &str = "b600306cfa76723fdec395e53a9b3d9fdb78b1e2d7a23c32fcbcd2dc6d0c4092";
    const V2_HASH: &str = "00dfb2400a25348356dd2b948577f75fd3b9e77535864ba636f02699fcb6a6ed";
    const V2_PAYLOAD_DIGEST: &str =
        "bcbb8bae0fbf151cc15e3891081a5a119bdb5f9f6196bf11fb6f15fa497224f5";
    const V2_SIG: &str =
        "Mq0mrRMKF7N7x8/C63jXYHCqvgXJJDSJjjwgnpuQ8vsGmXmWnBNzKo1XqM01FozoHGrDv5ah+FiTL/8PuuVmCw==";

    fn v2_key() -> SigningKey {
        SigningKey::from_bytes(&V2_SEED)
    }

    fn v2_signed(domain: Domain) -> (String, SignatureHeaderV2) {
        let signed = sign_content_v2_at(V2_BODY, domain, &v2_key(), "#", None, V2_AT);
        let header = parse_signature_line_v2(signed.lines().next().unwrap(), "#", None).unwrap();
        (signed, header)
    }

    #[test]
    fn v2_golden_vector_matches_independent_ed25519() {
        // Vectors computed with python3 `cryptography` (Ed25519 is deterministic).
        let payload = signed_payload_v2(Domain::Item, V2_AT, V2_HASH, V2_FP);
        assert_eq!(
            payload,
            format!("ryeos-signed-v2\nitem\n{V2_AT}\n{V2_HASH}\n{V2_FP}\ned25519-sha256")
                .into_bytes()
        );
        assert_eq!(crate::cas::sha256_hex(&payload), V2_PAYLOAD_DIGEST);
        assert_eq!(compute_fingerprint(&v2_key().verifying_key()), V2_FP);
        assert_eq!(content_hash(V2_BODY), V2_HASH);
        let signed = sign_content_v2_at(V2_BODY, Domain::Item, &v2_key(), "#", None, V2_AT);
        assert_eq!(
            signed,
            format!("# ryeos:signed:v2:{V2_AT}:{V2_HASH}:{V2_SIG}:{V2_FP}\n{V2_BODY}")
        );
    }

    #[test]
    fn v2_domain_strings_are_stable_and_distinct() {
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
    fn v2_round_trip_validates_under_the_signing_domain() {
        let (signed, header) = v2_signed(Domain::Item);
        assert_eq!(header.signed_at, V2_AT);
        let (body, parsed) = strip_canonical_signature_v2(&signed, "#", None, false).unwrap();
        assert_eq!(body, V2_BODY);
        assert_eq!(parsed.unwrap(), header);
        assert!(is_valid_signature_v2_for(
            Domain::Item,
            &header,
            &body,
            &v2_key().verifying_key()
        ));
        let key = v2_key().verifying_key();
        assert!(is_valid_signature_v2_with_lookup(
            Domain::Item,
            &header,
            V2_BODY,
            |fp| (fp == V2_FP).then_some(key)
        ));
        assert!(!is_valid_signature_v2_with_lookup(
            Domain::Item,
            &header,
            V2_BODY,
            |_| None
        ));
    }

    #[test]
    fn v2_an_edited_field_fails_verification() {
        let (_, header) = v2_signed(Domain::Item);
        let key = v2_key().verifying_key();
        assert!(is_valid_signature_v2_for(
            Domain::Item,
            &header,
            V2_BODY,
            &key
        ));

        let mut edited = header.clone();
        edited.signed_at = "2026-01-02T00:00:00Z".into();
        assert!(!is_valid_signature_v2_for(
            Domain::Item,
            &edited,
            V2_BODY,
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
            V2_BODY,
            &key
        ));

        let mut edited = header.clone();
        edited.signer_fingerprint = "0".repeat(64);
        assert!(!is_valid_signature_v2_for(
            Domain::Item,
            &edited,
            V2_BODY,
            &key
        ));
        // The signature itself rejects a changed fingerprint even when the
        // key check is bypassed.
        assert!(!verify_signature_v2(
            Domain::Item,
            &edited.signed_at,
            &edited.content_hash,
            &edited.signature_b64,
            &edited.signer_fingerprint,
            &key
        ));

        assert!(!is_valid_signature_v2_for(
            Domain::Evidence,
            &header,
            V2_BODY,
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
    fn v2_signature_never_verifies_under_another_domain() {
        let key = v2_key().verifying_key();
        for signed_under in Domain::ALL {
            let (_, header) = v2_signed(signed_under);
            for verified_under in Domain::ALL {
                let ok = is_valid_signature_v2_for(verified_under, &header, V2_BODY, &key);
                assert_eq!(
                    ok,
                    signed_under == verified_under,
                    "signed under {signed_under:?}, verified under {verified_under:?}"
                );
            }
        }
    }

    #[test]
    fn v2_refuses_a_v1_line_with_a_typed_error() {
        let signed = sign_content_at("body\n", &v2_key(), "#", None, V2_AT);
        let err = parse_signature_line_v2(signed.lines().next().unwrap(), "#", None).unwrap_err();
        assert_eq!(err, SignatureEnvelopeError::V1);
        assert_eq!(err.code(), "signature_envelope_v1");
        assert_eq!(
            err.to_string(),
            "this file was signed before the v2 envelope; re-sign it with the current tools, or reinstall from a current build"
        );
        let err = strip_canonical_signature_v2(&signed, "#", None, false).unwrap_err();
        assert_eq!(err, SignatureEnvelopeError::V1);
    }

    #[test]
    fn v2_round_trips_in_every_envelope() {
        let key = v2_key().verifying_key();
        for (prefix, suffix) in [
            ("#", None),
            ("<!--", Some("-->")),
            ("//", None),
            ("/*", Some("*/")),
        ] {
            for body in ["plain body\n", "crlf one\r\ncrlf two\r\n"] {
                let signed =
                    sign_content_v2_at(body, Domain::Item, &v2_key(), prefix, suffix, V2_AT);
                let line = signed.lines().next().unwrap();
                assert!(line.starts_with(&format!("{prefix} ryeos:signed:v2:")));
                if let Some(s) = suffix {
                    assert!(line.ends_with(s));
                }
                let (stripped, header) =
                    strip_canonical_signature_v2(&signed, prefix, suffix, false).unwrap();
                assert_eq!(stripped, body);
                let header = header.unwrap();
                assert!(is_valid_signature_v2_for(
                    Domain::Item,
                    &header,
                    &stripped,
                    &key
                ));
                assert_eq!(
                    content_hash_after_signature(&signed, prefix, suffix, false).unwrap(),
                    header.content_hash
                );
            }
        }
    }

    #[test]
    fn v2_shebang_placement_round_trips() {
        let key = v2_key().verifying_key();
        let body = "#!/usr/bin/env python3\nprint('ok')\n";
        let signed =
            sign_content_v2_at_with_options(body, Domain::Item, &v2_key(), "#", None, V2_AT, true);
        let mut lines = signed.lines();
        assert_eq!(lines.next().unwrap(), "#!/usr/bin/env python3");
        assert!(lines.next().unwrap().starts_with("# ryeos:signed:v2:"));
        let (stripped, header) = strip_canonical_signature_v2(&signed, "#", None, true).unwrap();
        assert_eq!(stripped, body);
        let header = header.unwrap();
        assert!(is_valid_signature_v2_for(
            Domain::Item,
            &header,
            &stripped,
            &key
        ));
        assert_eq!(
            content_hash_after_signature(&signed, "#", None, true).unwrap(),
            header.content_hash
        );
        // Without after_shebang the line at index 1 is out of position.
        assert_eq!(
            strip_canonical_signature_v2(&signed, "#", None, false).unwrap_err(),
            SignatureEnvelopeError::OutOfPosition
        );
    }

    #[test]
    fn v2_witness_signs_and_verifies_and_an_edited_field_fails() {
        let node = SigningKey::from_bytes(&V2_SEED);
        let digest = "ab".repeat(32);
        let at = "2026-01-02T03:04:05Z";
        let line = sign_witness_v2(&digest, at, 7, &node, "#", None);
        // Golden vector computed with python3 `cryptography`.
        assert_eq!(
            line,
            format!(
                "# ryeos:witness:v2:{at}:7:{digest}:dt80D0UzS7wpA6B+eqAW7saBRb42G5Xvon+NwScOfrJLyEOs9TW7qYHV2PKLeLpUGFED0cfzejpP4FtE/uGtBw==:{V2_FP}"
            )
        );
        assert_eq!(
            crate::cas::sha256_hex(&witness_payload_v2(&digest, at, 7, V2_FP)),
            "63de31f2c3fb7994e9e38f4f26c554c7936410c51f62ebe2650a3fa7b8c5b547"
        );
        let header = parse_witness_line_v2(&line, "#", None).unwrap();
        assert_eq!(header.witness_seq, 7);
        let key = node.verifying_key();
        assert!(verify_witness_v2(&header, &key));

        let mut edited = header.clone();
        edited.witnessed_at = "2026-01-02T03:04:06Z".into();
        assert!(!verify_witness_v2(&edited, &key));
        let mut edited = header.clone();
        edited.witness_seq = 8;
        assert!(!verify_witness_v2(&edited, &key));
        let mut edited = header.clone();
        edited.envelope_digest = "cd".repeat(32);
        assert!(!verify_witness_v2(&edited, &key));
        let mut edited = header.clone();
        edited.node_fingerprint = "0".repeat(64);
        assert!(!verify_witness_v2(&edited, &key));
        let other = SigningKey::from_bytes(&[43u8; 32]).verifying_key();
        assert!(!verify_witness_v2(&header, &other));

        let html = sign_witness_v2(&digest, at, 7, &node, "<!--", Some("-->"));
        let parsed = parse_witness_line_v2(&html, "<!--", Some("-->")).unwrap();
        assert_eq!(parsed, header);
    }
}
