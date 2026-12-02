//! The standing of every signer a bundle tree carries.
//!
//! A signed file states its signer and the content hash that signature
//! covers on its first line (or its second, after a shebang). This module
//! reads those statements from a tree and asks the trust store, one by one,
//! whether the signer may stand behind that exact hash. It judges standing
//! only: a signature that does not verify, a signer nobody pinned and a tree
//! whose hash differs are other refusals, raised where they always were.

use std::fs;
use std::io::Read as _;
use std::path::Path;

use ryeos_engine::trust::{SignerStandingRefusal, TrustStore};

/// How many leading bytes of a file are searched for its signature line.
const HEAD_BYTES: usize = 4096;

/// One signature a file states about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatedSignature {
    /// Path relative to the tree root, `/`-separated.
    pub path: String,
    pub fingerprint: String,
    pub content_hash: String,
}

/// A signer in the tree that has no standing for what it signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleSignerRefusal {
    pub path: String,
    pub fingerprint: String,
    pub content_hash: String,
    pub refusal: SignerStandingRefusal,
}

impl BundleSignerRefusal {
    /// The standing refusal's stable code.
    pub fn code(&self) -> &'static str {
        self.refusal.code()
    }
}

impl std::fmt::Display for BundleSignerRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: signer {} of {} (content {}): {}",
            self.refusal.code(),
            self.fingerprint,
            self.path,
            self.content_hash,
            self.refusal
        )
    }
}

impl std::error::Error for BundleSignerRefusal {}

/// The comment envelopes a signature line may sit in, chosen by the file's
/// extension the way the signing helper chooses them: Markdown items carry an
/// HTML comment, every other signed item a `#` comment. A file with another
/// extension is tried in each envelope in turn.
fn envelopes_for(path: &Path) -> &'static [(&'static str, Option<&'static str>)] {
    const HASH: (&str, Option<&str>) = ("#", None);
    const HTML: (&str, Option<&str>) = ("<!--", Some("-->"));
    const SLASHES: (&str, Option<&str>) = ("//", None);
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("md") => &[HTML],
        Some("yaml" | "yml" | "toml" | "sh" | "py") => &[HASH],
        _ => &[HASH, HTML, SLASHES],
    }
}

fn signature_in(line: &str, envelopes: &[(&str, Option<&str>)]) -> Option<(String, String)> {
    envelopes.iter().find_map(|(prefix, suffix)| {
        lillux::signature::parse_signature_line(line, prefix, *suffix)
            .map(|header| (header.signer_fingerprint, header.content_hash))
    })
}

/// The signature a file's head states: its first line, or its second after a
/// shebang. A file with no parseable signature line states none.
fn signature_of_head(head: &[u8], path: &Path) -> Option<(String, String)> {
    let envelopes = envelopes_for(path);
    let text = String::from_utf8_lossy(head);
    let mut lines = text.lines();
    let first = lines.next()?;
    if let Some(found) = signature_in(first, envelopes) {
        return Some(found);
    }
    if first.starts_with("#!") {
        return lines.next().and_then(|line| signature_in(line, envelopes));
    }
    None
}

/// Every signature the files below `root` state, in path order. An
/// unreadable entry is left out: reading it fails where the tree is used.
/// Symlinks are not followed.
pub fn stated_signatures(root: &Path) -> Vec<StatedSignature> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                pending.push(path);
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            let mut head = Vec::with_capacity(HEAD_BYTES);
            let read = fs::File::open(&path)
                .and_then(|file| file.take(HEAD_BYTES as u64).read_to_end(&mut head));
            if read.is_err() {
                continue;
            }
            if let Some((fingerprint, content_hash)) = signature_of_head(&head, &path) {
                found.push(StatedSignature {
                    path: path
                        .strip_prefix(root)
                        .unwrap_or(&path)
                        .display()
                        .to_string()
                        .replace('\\', "/"),
                    fingerprint,
                    content_hash,
                });
            }
        }
    }
    found.sort_by(|left, right| left.path.cmp(&right.path));
    found
}

/// Ask the trust store whether every signer in the tree may stand behind
/// what it signed. Only files that state a parseable signature are judged; a
/// file without one is never judged and never counts as revoked. The first signer without standing is returned; the
/// manifest and every item are judged the same way, each by its own hash, so
/// a record vouching for one statement covers no other.
pub fn audit_tree_signers(root: &Path, trust: &TrustStore) -> Result<(), BundleSignerRefusal> {
    for stated in stated_signatures(root) {
        trust
            .signer_standing(&stated.fingerprint, &stated.content_hash)
            .map_err(|refusal| BundleSignerRefusal {
                path: stated.path.clone(),
                fingerprint: stated.fingerprint.clone(),
                content_hash: stated.content_hash.clone(),
                refusal,
            })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HASH: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn line(prefix: &str, suffix: &str) -> String {
        format!("{prefix} ryeos:signed:2026-01-01T00:00:00Z:{HASH}:c2ln:{FP}{suffix}")
    }

    #[test]
    fn a_statement_is_read_in_the_envelope_of_its_extension() {
        for (name, prefix, suffix) in [
            ("a.yaml", "#", ""),
            ("a.py", "#", ""),
            ("a.md", "<!--", " -->"),
            ("a.txt", "//", ""),
        ] {
            let text = format!("{}\nbody\n", line(prefix, suffix));
            assert_eq!(
                signature_of_head(text.as_bytes(), Path::new(name)),
                Some((FP.to_owned(), HASH.to_owned())),
                "{name}"
            );
        }
        // A Markdown item states its signature in an HTML comment only.
        let hash_in_md = format!("{}\nbody\n", line("#", ""));
        assert_eq!(
            signature_of_head(hash_in_md.as_bytes(), Path::new("a.md")),
            None
        );
    }

    #[test]
    fn a_shebang_file_states_its_signature_on_line_two() {
        let path = Path::new("a.sh");
        let text = format!("#!/bin/sh\n{}\n", line("#", ""));
        assert_eq!(
            signature_of_head(text.as_bytes(), path),
            Some((FP.to_owned(), HASH.to_owned()))
        );
        let late = format!("plain\n{}\n", line("#", ""));
        assert_eq!(signature_of_head(late.as_bytes(), path), None);
    }

    #[test]
    fn a_tree_walk_lists_each_signed_file_and_skips_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".ryeos/tools")).unwrap();
        std::fs::write(
            dir.path().join(".ryeos/manifest.yaml"),
            line("#", "") + "\n",
        )
        .unwrap();
        std::fs::write(dir.path().join(".ryeos/tools/a.py"), line("#", "") + "\n").unwrap();
        std::fs::write(dir.path().join("README.txt"), "no signature\n").unwrap();
        std::fs::write(dir.path().join("blob.bin"), [0xff_u8, 0xfe, 0x00]).unwrap();
        let paths: Vec<_> = stated_signatures(dir.path())
            .into_iter()
            .map(|stated| stated.path)
            .collect();
        assert_eq!(paths, [".ryeos/manifest.yaml", ".ryeos/tools/a.py"]);
    }
}
