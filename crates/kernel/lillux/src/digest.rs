//! A SHA-256 digest with one text form: `sha256:<64 lowercase hex>`. The tag
//! names the algorithm, so a stored digest is never read as an untagged hex
//! string and a different algorithm is refused rather than compared.

use std::fmt;

use sha2::{Digest, Sha256};

const TAG: &str = "sha256";

/// The length in hex characters of one digest of the content-address
/// algorithm. `cas::valid_hash` and `cas::shard_path` read this one constant;
/// moving the store to another algorithm changes it here and nowhere else.
pub const HASH_HEX_LEN: usize = 64;

// `decode_hex` returns 32 bytes, two hex characters each.
const _: () = assert!(HASH_HEX_LEN == 2 * 32);

/// A parsed SHA-256 digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256Digest([u8; 32]);

/// Why digest text did not parse. Each variant carries a stable code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DigestParseError {
    /// No `<algorithm>:` prefix.
    Untagged,
    /// A tag other than `sha256`.
    AlgorithmUnknown(String),
    /// Bad hex, or the wrong length after the tag.
    Malformed,
}

impl DigestParseError {
    /// The stable refusal code.
    pub const fn code(&self) -> &'static str {
        match self {
            DigestParseError::Untagged => "digest_untagged",
            DigestParseError::AlgorithmUnknown(_) => "digest_algorithm_unknown",
            DigestParseError::Malformed => "digest_malformed",
        }
    }
}

impl fmt::Display for DigestParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DigestParseError::Untagged => write!(
                f,
                "{}: a digest is written `sha256:<64 lowercase hex>`",
                self.code()
            ),
            DigestParseError::AlgorithmUnknown(tag) => write!(
                f,
                "{}: `{tag}` is not an admitted digest algorithm; only `sha256` is",
                self.code()
            ),
            DigestParseError::Malformed => write!(
                f,
                "{}: a sha256 digest is exactly 64 lowercase hex characters",
                self.code()
            ),
        }
    }
}

impl std::error::Error for DigestParseError {}

fn decode_hex(hex: &str) -> Result<[u8; 32], DigestParseError> {
    let bytes = hex.as_bytes();
    if bytes.len() != HASH_HEX_LEN {
        return Err(DigestParseError::Malformed);
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(DigestParseError::Malformed),
    };
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        *slot = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(out)
}

impl Sha256Digest {
    /// Parse `sha256:<64 lowercase hex>`.
    pub fn parse(text: &str) -> Result<Self, DigestParseError> {
        let Some((tag, hex)) = text.split_once(':') else {
            return Err(DigestParseError::Untagged);
        };
        if tag != TAG {
            return Err(DigestParseError::AlgorithmUnknown(tag.to_string()));
        }
        decode_hex(hex).map(Self)
    }

    /// Read a caller's bare 64-hex SHA-256. This is used only to compare a
    /// stored tagged vouch against the bare content digests callers hold
    /// (item hashes, endorsement digests); it is the one listed exception to
    /// the tagged-only text form and must not be used to read stored or
    /// operator-supplied digests.
    pub fn from_bare_hex(hex: &str) -> Result<Self, DigestParseError> {
        decode_hex(hex).map(Self)
    }

    /// The SHA-256 of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// The 64 lowercase hex characters without the tag.
    pub fn to_bare_hex(&self) -> String {
        let mut out = String::with_capacity(HASH_HEX_LEN);
        for byte in self.0 {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    /// The raw digest bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{TAG}:{}", self.to_bare_hex())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_the_tagged_text() {
        let digest = Sha256Digest::of(b"abc");
        let text = digest.to_string();
        assert_eq!(
            text,
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(Sha256Digest::parse(&text).unwrap(), digest);
        assert_eq!(digest.to_bare_hex(), text["sha256:".len()..]);
    }

    #[test]
    fn untagged_is_refused() {
        let bare = Sha256Digest::of(b"abc").to_bare_hex();
        let refused = Sha256Digest::parse(&bare).unwrap_err();
        assert_eq!(refused.code(), "digest_untagged");
        assert!(refused.to_string().starts_with("digest_untagged: "));
    }

    #[test]
    fn another_algorithm_is_refused() {
        let text = format!("sha512:{}", "a".repeat(128));
        let refused = Sha256Digest::parse(&text).unwrap_err();
        assert_eq!(refused.code(), "digest_algorithm_unknown");
        assert!(
            refused
                .to_string()
                .starts_with("digest_algorithm_unknown: ")
        );
    }

    #[test]
    fn bad_hex_and_wrong_length_are_refused() {
        for text in [
            format!("sha256:{}", "g".repeat(64)),
            format!("sha256:{}", "A".repeat(64)),
            format!("sha256:{}", "a".repeat(63)),
            format!("sha256:{}", "a".repeat(65)),
            "sha256:".to_string(),
        ] {
            let refused = Sha256Digest::parse(&text).unwrap_err();
            assert_eq!(refused.code(), "digest_malformed", "{text}");
        }
        assert_eq!(
            Sha256Digest::from_bare_hex("zz").unwrap_err().code(),
            "digest_malformed"
        );
    }

    #[test]
    fn bare_hex_equals_the_tagged_parse() {
        let digest = Sha256Digest::of(b"abc");
        assert_eq!(
            Sha256Digest::from_bare_hex(&digest.to_bare_hex()).unwrap(),
            Sha256Digest::parse(&digest.to_string()).unwrap()
        );
    }
}
