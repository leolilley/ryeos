// Before the one key path verifies Ed25519 strictly everywhere, every signature
// in the tree that verifies today must still verify under the strict rules.
//
// The sweep reads every text file of the repository (target, .git and
// node_modules aside). It collects:
// - every `ed25519:<base64>` key literal. A key in a trust document, config,
//   profile or doc (any file but Rust source) is a shipped, seed or pinned key
//   and must parse through the one path, so a small-order key fails the sweep.
//   A literal in Rust source is test code and is only counted;
// - every `ryeos:signed:` line. Each line whose signer is one of the collected
//   keys is verified over its content hash through `PublicKey::verify`, and a
//   signature that verifies only under the non-strict rules
//   (`ed25519_signature_not_strict`) fails the sweep, and so does one that
//   does not verify at all: a signed file whose signer is known must carry a
//   signature that verifies.
//
// Signers with no key anywhere in the tree are counted by fingerprint and
// reported; nothing can pin them, so nothing can trust them. Run with
// `-- --nocapture` to read the counts.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use lillux::crypto::key::VerifyError;
use lillux::crypto::{KeySignature, PublicKey};

const SKIPPED_DIRS: &[&str] = &["target", ".git", "node_modules"];
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const KEY_TAG: &str = "ed25519:";
const KEY_B64_LEN: usize = 44;
const SIGNED_MARK: &str = "ryeos:signed:";

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository root")
}

fn text_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            let name = entry.file_name();
            if !SKIPPED_DIRS.iter().any(|skip| name == *skip) {
                text_files(&path, out);
            }
        } else if kind.is_file()
            && entry
                .metadata()
                .map(|m| m.len() <= MAX_FILE_BYTES)
                .unwrap_or(false)
        {
            out.push(path);
        }
    }
}

fn key_literals(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    for (at, _) in text.match_indices(KEY_TAG) {
        let end = at + KEY_TAG.len() + KEY_B64_LEN;
        if let Some(candidate) = text.get(at..end) {
            let encoded = &candidate[KEY_TAG.len()..];
            if encoded.ends_with('=')
                && base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .is_ok_and(|bytes| bytes.len() == 32)
            {
                found.push(candidate);
            }
        }
    }
    found
}

/// (signed time, content hash, signature field, signer fingerprint) of a signed
/// line.
fn signed_line(line: &str) -> Option<(&str, &str, &str, &str)> {
    let at = line.find(SIGNED_MARK)?;
    let payload = line[at + SIGNED_MARK.len()..].split_whitespace().next()?;
    let mut parts = payload.rsplitn(4, ':');
    let fingerprint = parts.next()?;
    let signature = parts.next()?;
    let hash = parts.next()?;
    let signed_at = parts.next()?;
    let is_hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    (is_hex64(fingerprint) && is_hex64(hash)).then_some((signed_at, hash, signature, fingerprint))
}

/// The base64 forms the item-line verifier accepts today, in its order.
fn decode_signature(encoded: &str) -> Option<Vec<u8>> {
    let engines = &base64::engine::general_purpose::STANDARD;
    engines
        .decode(encoded)
        .or_else(|_| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded.trim_end_matches('='))
        })
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(encoded))
        .ok()
}

#[test]
fn every_signature_in_the_tree_that_verifies_today_verifies_strictly() {
    let root = repository_root();
    let mut files = Vec::new();
    text_files(&root, &mut files);

    let mut texts = Vec::new();
    for path in files {
        if let Ok(text) = std::fs::read_to_string(&path) {
            let relative = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            texts.push((relative, text));
        }
    }

    let mut keys: HashMap<String, PublicKey> = HashMap::new();
    let mut refused_pinned = Vec::new();
    let mut rust_literals = 0usize;
    for (relative, text) in &texts {
        let in_rust = relative.ends_with(".rs");
        for literal in key_literals(text) {
            match PublicKey::parse(literal) {
                Ok(key) => {
                    keys.insert(key.fingerprint().to_hex(), key);
                }
                Err(error) if !in_rust => {
                    refused_pinned.push(format!("{relative}: {literal}: {error}"));
                }
                Err(_) => {}
            }
            if in_rust {
                rust_literals += 1;
            }
        }
    }

    let mut strict = 0usize;
    let mut not_strict = Vec::new();
    let mut invalid = Vec::new();
    let mut unpinned: BTreeMap<String, usize> = BTreeMap::new();
    for (relative, text) in &texts {
        for line in text.lines() {
            let Some((signed_at, hash, field, fingerprint)) = signed_line(line) else {
                continue;
            };
            let Some(key) = keys.get(fingerprint) else {
                *unpinned.entry(fingerprint.to_string()).or_default() += 1;
                continue;
            };
            let Some(signature) = field
                .strip_prefix("ed25519.")
                .and_then(decode_signature)
                .and_then(|b| KeySignature::from_bytes(&b).ok())
            else {
                invalid.push(format!("{relative}: undecodable signature"));
                continue;
            };
            // The line verifies under the one kind of document it was signed for.
            let mut verdict = Err(VerifyError::Invalid);
            for domain in lillux::signature::envelope::LineDomain::ALL {
                let message = lillux::signature::envelope::signed_message(
                    domain,
                    signed_at,
                    hash,
                    fingerprint,
                );
                verdict = key.verify(message.as_bytes(), &signature);
                if verdict.is_ok() {
                    break;
                }
            }
            match verdict {
                Ok(()) => strict += 1,
                Err(VerifyError::Ed25519NotStrict) => not_strict.push(relative.clone()),
                Err(error) => invalid.push(format!("{relative}: {}", error.code())),
            }
        }
    }

    eprintln!(
        "strict signature sweep: {} files read, {} distinct keys ({} literals in Rust source), \
         {strict} signatures verify strictly, {} not strict, {} invalid, unpinned signers {:?}",
        texts.len(),
        keys.len(),
        rust_literals,
        not_strict.len(),
        invalid.len(),
        unpinned,
    );
    for line in &invalid {
        eprintln!("  invalid: {line}");
    }

    assert!(
        refused_pinned.is_empty(),
        "shipped, seed or pinned keys refused by the one parse: {refused_pinned:#?}"
    );
    assert!(
        not_strict.is_empty(),
        "signatures valid only under the non-strict rules: {not_strict:#?}"
    );
    assert!(
        invalid.is_empty(),
        "signatures by a known signer that do not verify: {invalid:#?}"
    );
    assert!(
        strict >= 1000,
        "only {strict} signatures verified: the sweep did not reach the signed tree"
    );
}
