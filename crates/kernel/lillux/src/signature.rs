use crate::crypto::{Ed25519SigningKey, KeyAlgorithm};
use base64::Engine as _;
use sha2::{Digest, Sha256};

/// Canonical prefix for the Ed25519 signature envelope.
///
/// Every signed item carries this marker so the loader can distinguish
/// signature lines from body content. Changing this value invalidates
/// all existing signatures — only change between major versions.
pub const SIGNATURE_PREFIX: &str = "ryeos:signed:";

pub mod domains;

mod envelope;

pub use envelope::*;

/// An item whose content is a framed signing-domain message: its first line
/// is a registered signing domain, so the item's content hash equals the
/// digest that domain signs. Signing it would mint a valid signature for the
/// other domain, so the item signer refuses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemContentFramed {
    /// The signing domain the content starts with.
    pub domain: &'static str,
}

impl ItemContentFramed {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        "item_content_is_framed_message"
    }
}

impl std::fmt::Display for ItemContentFramed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: item content starts with the signing domain `{}` and would sign as a message of that domain",
            self.code(),
            self.domain
        )
    }
}

impl std::error::Error for ItemContentFramed {}

/// Refuse content whose first line is exactly a registered signing domain
/// (the whole content, or the domain followed by `\n`). Content that only
/// contains a domain string later, or a longer first line that merely begins
/// with one, is ordinary item content.
pub fn refuse_framed_item_content(content: &str) -> Result<(), ItemContentFramed> {
    for &domain in domains::SIGNING_DOMAINS {
        if let Some(rest) = content.strip_prefix(domain)
            && (rest.is_empty() || rest.starts_with('\n'))
        {
            return Err(ItemContentFramed { domain });
        }
    }
    Ok(())
}

pub fn content_hash(content: &str) -> String {
    crate::cas::sha256_hex(content.as_bytes())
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
pub(crate) fn fixed_hex_digest(input: &[u8]) -> [u8; 64] {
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
    domain: Domain,
    signing_key: &Ed25519SigningKey,
    prefix: &str,
    suffix: Option<&str>,
    maximum_bytes: usize,
) -> Result<String, &'static str> {
    refuse_framed_item_content(body).map_err(|refused| refused.code())?;
    let newline = preferred_newline(body);
    let mut signed_at = FixedSignedAt {
        bytes: [0; 32],
        used: 0,
    };
    crate::time::iso8601_now_into(&mut signed_at)
        .map_err(|_| "signature timestamp exceeds fixed storage")?;
    // Same envelope as sign_content_at_with_options with after_shebang=false:
    // prefix + space + marker + timestamp + four colons + SHA256 hex (64)
    // + algorithm tag + Ed25519 base64 (88) + fingerprint hex (64) + optional
    // suffix + newline.
    let algorithm_tag = KeyAlgorithm::Ed25519.tag();
    let envelope = prefix
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(SIGNATURE_PREFIX.len()))
        .and_then(|n| n.checked_add(signed_at.used))
        .and_then(|n| n.checked_add(4 + 64 + algorithm_tag.len() + 88 + 64))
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
    let fingerprint = fixed_hex_digest(signing_key.public_key().raw_bytes());
    let (payload, payload_len) = signed_payload_fixed(
        domain,
        &signed_at.bytes[..signed_at.used],
        &hash,
        &fingerprint,
        algorithm_tag,
    )
    .ok_or("signed payload exceeds fixed storage")?;
    let signature = signing_key.sign(&payload[..payload_len]);
    let mut encoded = [0; 88];
    let encoded_len = base64::engine::general_purpose::STANDARD
        .encode_slice(signature.as_bytes(), &mut encoded)
        .map_err(|_| "signature base64 exceeds fixed storage")?;
    if encoded_len != encoded.len() {
        return Err("signature base64 length changed");
    }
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
        algorithm_tag.as_bytes(),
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

pub(crate) fn split_shebang_body(body: &str, after_shebang: bool) -> (Option<&str>, &str) {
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

pub(crate) fn preferred_newline(content: &str) -> &'static str {
    match content.find('\n') {
        Some(index) if index > 0 && content.as_bytes()[index - 1] == b'\r' => "\r\n",
        _ => "\n",
    }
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

pub(crate) fn is_signature_line(line: &str, prefix: &str, suffix: Option<&str>) -> bool {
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

#[cfg(test)]
mod tests;
