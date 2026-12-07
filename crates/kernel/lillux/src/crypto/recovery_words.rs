//! Recovery words: 24 words that stand for 256 bits of entropy, and the
//! identity key derived from them.
//!
//! The words are the BIP39 English list and checksum (the first 8 bits of the
//! SHA-256 of the entropy are the 24th word's low bits), so any tool that
//! reads BIP39 phrases reads these as a phrase. The key is not a BIP32 or
//! BIP39-seed key: the Ed25519 seed is HKDF-SHA256 over the 32-byte entropy
//! with a fixed label, so the words reach the key by one documented step.
//!
//! The entropy is held in a zeroizing buffer, `Debug` prints no word, and no
//! function here writes the words anywhere.

use std::fmt;
use std::sync::LazyLock;

use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize as _, Zeroizing};

use super::SigningKey;

/// The BIP39 English list, one word per line, in list order.
const WORD_LIST_SOURCE: &str = include_str!("recovery_words_english.txt");

/// Words in a phrase: 256 bits of entropy plus an 8-bit checksum, 11 bits each.
pub const RECOVERY_WORD_COUNT: usize = 24;

/// The HKDF info label: purpose, algorithm and version of the derived key.
const IDENTITY_KEY_INFO: &[u8] = b"ryeos recovery words identity key ed25519 v1";

static WORDS: LazyLock<Vec<&'static str>> = LazyLock::new(|| WORD_LIST_SOURCE.lines().collect());

/// Why a phrase was not accepted. The text never repeats a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryWordsError {
    /// The phrase does not have exactly 24 words.
    WrongLength { found: usize },
    /// The word at this 1-based position is not in the list.
    UnknownWord { position: usize },
    /// Every word is in the list but the checksum does not match.
    ChecksumInvalid,
}

impl RecoveryWordsError {
    /// The stable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::WrongLength { .. } => "recovery_words_wrong_length",
            Self::UnknownWord { .. } => "recovery_words_unknown_word",
            Self::ChecksumInvalid => "recovery_words_checksum_invalid",
        }
    }
}

impl fmt::Display for RecoveryWordsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLength { found } => write!(
                f,
                "{}: the phrase has {found} words; it must have {RECOVERY_WORD_COUNT}",
                self.code()
            ),
            Self::UnknownWord { position } => write!(
                f,
                "{}: word {position} is not in the word list",
                self.code()
            ),
            Self::ChecksumInvalid => write!(
                f,
                "{}: the words are all in the list but do not belong together; check each one",
                self.code()
            ),
        }
    }
}

impl std::error::Error for RecoveryWordsError {}

/// A recovery phrase: 256 bits of entropy.
pub struct RecoveryWords {
    entropy: Zeroizing<[u8; 32]>,
}

impl RecoveryWords {
    fn from_entropy(entropy: Zeroizing<[u8; 32]>) -> Self {
        Self { entropy }
    }

    /// The phrase for these 32 bytes of entropy.
    pub fn from_entropy_bytes(entropy: &[u8; 32]) -> Self {
        Self::from_entropy(Zeroizing::new(*entropy))
    }

    /// Read a typed phrase: case and whitespace are ignored, every word must
    /// be in the list, and the checksum must hold.
    pub fn parse(text: &str) -> Result<Self, RecoveryWordsError> {
        let lowered = Zeroizing::new(text.to_lowercase());
        let typed: Vec<&str> = lowered.split_whitespace().collect();
        if typed.len() != RECOVERY_WORD_COUNT {
            return Err(RecoveryWordsError::WrongLength { found: typed.len() });
        }
        let mut indexes = Zeroizing::new([0u16; RECOVERY_WORD_COUNT]);
        for (slot, (position, word)) in indexes.iter_mut().zip(typed.iter().enumerate()) {
            let index = WORDS
                .binary_search(word)
                .map_err(|_| RecoveryWordsError::UnknownWord {
                    position: position + 1,
                })?;
            *slot = index as u16;
        }
        // 24 * 11 = 264 bits: 256 of entropy then 8 of checksum.
        let mut bits = Zeroizing::new([0u8; 33]);
        for (position, index) in indexes.iter().enumerate() {
            for bit in 0..11 {
                if (index >> (10 - bit)) & 1 == 1 {
                    let at = position * 11 + bit;
                    bits[at / 8] |= 0x80 >> (at % 8);
                }
            }
        }
        let mut entropy = Zeroizing::new([0u8; 32]);
        entropy.copy_from_slice(&bits[..32]);
        if checksum_byte(&entropy) != bits[32] {
            return Err(RecoveryWordsError::ChecksumInvalid);
        }
        Ok(Self::from_entropy(entropy))
    }

    /// The 24 words, in order.
    pub fn words(&self) -> Vec<&'static str> {
        let mut bits = Zeroizing::new([0u8; 33]);
        bits[..32].copy_from_slice(&*self.entropy);
        bits[32] = checksum_byte(&self.entropy);
        (0..RECOVERY_WORD_COUNT)
            .map(|position| {
                let mut index = 0usize;
                for bit in 0..11 {
                    let at = position * 11 + bit;
                    index = (index << 1) | usize::from((bits[at / 8] >> (7 - at % 8)) & 1);
                }
                WORDS[index]
            })
            .collect()
    }

    /// The phrase as one line of space-separated words, in a zeroizing buffer.
    pub fn phrase(&self) -> Zeroizing<String> {
        Zeroizing::new(self.words().join(" "))
    }

    /// The identity key the words stand for: the Ed25519 seed is
    /// HKDF-SHA256(ikm = the 32-byte entropy, no salt, a fixed label).
    pub fn identity_signing_key(&self) -> SigningKey {
        let mut seed = super::key_file::hkdf_sha256_32(&*self.entropy, &[], IDENTITY_KEY_INFO);
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        key
    }
}

impl fmt::Debug for RecoveryWords {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryWords([REDACTED])")
    }
}

fn checksum_byte(entropy: &[u8; 32]) -> u8 {
    Sha256::digest(entropy)[0]
}

/// New recovery words from 256 bits of operating-system randomness.
pub fn generate_recovery_words() -> RecoveryWords {
    let mut entropy = Zeroizing::new(super::generate_random_bytes::<32>());
    let words = RecoveryWords::from_entropy_bytes(&entropy);
    entropy.zeroize();
    words
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Signer as _;

    const ZEROS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    const SEVEN_F: &str = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";
    const EIGHTY: &str = "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn the_word_list_is_the_published_bip39_english_list() {
        assert_eq!(
            crate::sha256_hex(WORD_LIST_SOURCE.as_bytes()),
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
        );
        assert_eq!(WORDS.len(), 2048);
        assert!(WORDS.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn published_vectors_convert_both_ways() {
        for (entropy, phrase) in [
            ([0u8; 32], ZEROS),
            ([0x7f; 32], SEVEN_F),
            ([0x80; 32], EIGHTY),
        ] {
            let words = RecoveryWords::from_entropy_bytes(&entropy);
            assert_eq!(words.words().join(" "), phrase);
            let parsed = RecoveryWords::parse(phrase).unwrap();
            assert_eq!(*parsed.entropy, entropy);
        }
    }

    #[test]
    fn parse_ignores_case_and_whitespace() {
        let messy = format!("  {}\n\t", SEVEN_F.to_uppercase().replace(' ', "  \n "));
        assert_eq!(*RecoveryWords::parse(&messy).unwrap().entropy, [0x7f; 32]);
    }

    #[test]
    fn a_wrong_last_word_fails_the_checksum() {
        let bad = ZEROS.replace(" art", " abandon");
        let error = RecoveryWords::parse(&bad).unwrap_err();
        assert_eq!(error.code(), "recovery_words_checksum_invalid");
    }

    #[test]
    fn an_unknown_word_is_named_by_position_not_text() {
        let bad = ZEROS.replacen("abandon", "abandonx", 1);
        let error = RecoveryWords::parse(&bad).unwrap_err();
        assert_eq!(error, RecoveryWordsError::UnknownWord { position: 1 });
        assert_eq!(error.code(), "recovery_words_unknown_word");
        assert!(!error.to_string().contains("abandonx"));
    }

    #[test]
    fn the_wrong_number_of_words_is_refused() {
        let short = ZEROS.rsplit_once(' ').unwrap().0;
        assert_eq!(
            RecoveryWords::parse(short).unwrap_err().code(),
            "recovery_words_wrong_length"
        );
        assert_eq!(
            RecoveryWords::parse("").unwrap_err(),
            RecoveryWordsError::WrongLength { found: 0 }
        );
    }

    #[test]
    fn the_identity_key_matches_the_pinned_hkdf_vectors() {
        // HKDF-SHA256(ikm = entropy, salt = none, info = the label), then the
        // Ed25519 public key of that seed, computed outside this crate.
        for (entropy, seed, public) in [
            (
                [0u8; 32],
                "117d987e7894554e6f72c745462cde185ff81334945cc5f6692b8b7e6e84180d",
                "e593af1501b03a8b81755f1c8a3ce22f5c097e7e5d8e5df5b643624c7988cdd6",
            ),
            (
                [0x7f; 32],
                "97714f8ab427375b09cb0a2d05164f62e7c855d88ebe15bdf8c341a93f16de32",
                "fe54361d90679e6f702d5819e3d58176ca42cd969bef832479cd4253863edf40",
            ),
        ] {
            let key = RecoveryWords::from_entropy_bytes(&entropy).identity_signing_key();
            assert_eq!(hex(&key.to_bytes()), seed);
            assert_eq!(hex(key.verifying_key().as_bytes()), public);
            let signature = key.sign(b"m");
            assert!(key.verifying_key().verify_strict(b"m", &signature).is_ok());
        }
    }

    #[test]
    fn generated_words_round_trip_and_differ() {
        let first = generate_recovery_words();
        let second = generate_recovery_words();
        assert_ne!(*first.phrase(), *second.phrase());
        let parsed = RecoveryWords::parse(&first.phrase()).unwrap();
        assert_eq!(*parsed.entropy, *first.entropy);
        assert_eq!(first.words().len(), RECOVERY_WORD_COUNT);
    }

    #[test]
    fn debug_never_prints_a_word() {
        let words = RecoveryWords::parse(SEVEN_F).unwrap();
        let shown = format!("{words:?}");
        assert!(!shown.contains("legal") && !shown.contains("winner"));
        assert_eq!(shown, "RecoveryWords([REDACTED])");
    }
}
