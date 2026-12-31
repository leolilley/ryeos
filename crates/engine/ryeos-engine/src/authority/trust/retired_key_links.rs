//! Key links are no longer a way for a key to join an owner. A node that
//! recorded links before they were removed still has their files under
//! `<app_root>/.ryeos/node/trust/links/`. This module finds those files so
//! daemon start can refuse with `key_links_retired`, and doctor and the node
//! upgrade check can list them, each with the key it joined, the principal it
//! joined it to and its expiry.
//!
//! The read is for display only. Nothing here verifies a signature, and
//! nothing here is an owner source: the resolver never reads this directory,
//! and no key gains or keeps an owner because a file names it.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use super::{
    MAX_TRUST_DIRECTORY_BYTES, MAX_TRUST_DOCUMENT_BYTES, MAX_TRUST_DOCUMENTS,
    MAX_TRUST_TRAVERSAL_ENTRIES, NODE_TRUST_DIR, TrustError,
};

/// The typed code daemon start and doctor give a node that still holds key
/// link files.
pub const KEY_LINKS_RETIRED: &str = "key_links_retired";

/// The directory the removed key links were stored in, below
/// `<app_root>/.ryeos/node/trust`.
const RETIRED_KEY_LINKS_DIR: &str = "links";

/// The directory of withdrawn links inside it.
const RETIRED_KEY_LINK_TOMBSTONES_DIR: &str = "revoked";

/// `<app_root>/.ryeos/node/trust/links`: where a node recorded key links
/// before they were removed.
pub fn retired_key_links_dir(app_root: &Path) -> PathBuf {
    app_root
        .join(crate::AI_DIR)
        .join(NODE_TRUST_DIR)
        .join(RETIRED_KEY_LINKS_DIR)
}

/// What one file left in the retired links directory says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetiredKeyLinkFile {
    /// A recorded link: the key it joined, the principal it joined that key
    /// to, and when it would have ended.
    Link {
        key: String,
        principal: String,
        not_after: String,
    },
    /// The record that a link was withdrawn.
    Tombstone { link_id: String, revoked_at: String },
    /// A file that could not be read as either.
    Unreadable { reason: String },
}

/// One file left in the retired links directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredKeyLink {
    /// The path relative to the links directory.
    pub path: PathBuf,
    pub file: RetiredKeyLinkFile,
}

impl RetiredKeyLink {
    /// One line naming the file and what it says.
    pub fn describe(&self) -> String {
        let path = self.path.display();
        match &self.file {
            RetiredKeyLinkFile::Link {
                key,
                principal,
                not_after,
            } => format!("{path}: key {key} joined to {principal}, until {not_after}"),
            RetiredKeyLinkFile::Tombstone {
                link_id,
                revoked_at,
            } => format!("{path}: withdrawal of link {link_id} at {revoked_at}"),
            RetiredKeyLinkFile::Unreadable { reason } => {
                format!("{path}: could not be read ({reason})")
            }
        }
    }
}

/// The body of a node-signed text file: everything after its `#` signature
/// line, or the whole text when it has none.
fn signed_body(text: &str) -> &str {
    match text.split_once('\n') {
        Some((first, rest)) if first.starts_with("# ryeos:signed:") => rest,
        _ => text,
    }
}

fn text_field<'a>(value: &'a serde_json::Value, path: &[&str]) -> Option<&'a str> {
    path.iter()
        .try_fold(value, |value, key| value.get(key))
        .and_then(serde_json::Value::as_str)
}

fn read_file(tombstone: bool, bytes: &[u8]) -> RetiredKeyLinkFile {
    let unreadable = |reason: &str| RetiredKeyLinkFile::Unreadable {
        reason: reason.to_owned(),
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return unreadable("not UTF-8 text");
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(signed_body(text)) else {
        return unreadable("not a JSON document");
    };
    if tombstone {
        match (
            text_field(&value, &["link_id"]),
            text_field(&value, &["revoked_at"]),
        ) {
            (Some(link_id), Some(revoked_at)) => RetiredKeyLinkFile::Tombstone {
                link_id: link_id.to_owned(),
                revoked_at: revoked_at.to_owned(),
            },
            _ => unreadable("not a link withdrawal"),
        }
    } else {
        let body = ["link", "body"];
        let field = |name: &str| text_field(&value, &[body[0], body[1], name]);
        match (field("key"), field("principal"), field("not_after")) {
            (Some(key), Some(principal), Some(not_after)) => RetiredKeyLinkFile::Link {
                key: key.to_owned(),
                principal: principal.to_owned(),
                not_after: not_after.to_owned(),
            },
            _ => unreadable("not a key link"),
        }
    }
}

/// Every file left in the retired links directory, sorted by path. An absent
/// or empty directory gives none. The traversal and each file are bounded
/// like every other trust store read; a directory too large to read is a
/// typed refusal, and a file that cannot be parsed is listed as unreadable.
pub fn retired_key_links(app_root: &Path) -> Result<Vec<RetiredKeyLink>, TrustError> {
    let root = retired_key_links_dir(app_root);
    let mut found: Vec<RetiredKeyLink> = Vec::new();
    let mut total = 0_u64;
    lillux::visit_regular_files_no_follow_bounded(
        &root,
        lillux::DirectoryTraversalBudget::new(MAX_TRUST_TRAVERSAL_ENTRIES, 1),
        |_, _| Ok(false),
        |relative, file| {
            if found.len() >= MAX_TRUST_DOCUMENTS {
                anyhow::bail!("the retired key links directory exceeds {MAX_TRUST_DOCUMENTS} files");
            }
            let bytes = lillux::read_open_regular_file_bounded(file, MAX_TRUST_DOCUMENT_BYTES)?;
            total = total.saturating_add(bytes.len() as u64);
            if total > MAX_TRUST_DIRECTORY_BYTES {
                anyhow::bail!(
                    "the retired key links directory exceeds {MAX_TRUST_DIRECTORY_BYTES} aggregate bytes"
                );
            }
            let tombstone = relative
                .parent()
                .and_then(Path::file_name)
                .and_then(OsStr::to_str)
                == Some(RETIRED_KEY_LINK_TOMBSTONES_DIR);
            found.push(RetiredKeyLink {
                path: relative.to_path_buf(),
                file: read_file(tombstone, &bytes),
            });
            Ok(())
        },
    )
    .map_err(|error| TrustError::Unreadable {
        path: root.clone(),
        reason: format!("{error:#}"),
    })?;
    found.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(found)
}

/// What the operator does about the files left in the retired links
/// directory. Every place that reports them (daemon start, doctor and the
/// node upgrade check) gives this same text, so none drops a caveat: no
/// command in this release writes the record event, and a grant gives scopes
/// but not ownership.
pub fn key_links_retired_cure(app_root: &Path) -> String {
    let dir = retired_key_links_dir(app_root);
    format!(
        "Note the keys listed. For each key that should keep acting for its owner, add it to \
         the owner's principal record (an add_key event signed by an existing key of the \
         owner and by that key) and, with the node stopped, pin the record with \
         `ryeos trust principal pin`. This release has no command that writes that event; a \
         later release before 0.6.0 adds one. Until then you may give the key its own grant \
         with `ryeos authorize-client`: a grant gives the key scopes but not its owner, so \
         the owner's threads and project heads do not show under the grant. Then remove {dir} \
         and start the node.\n\
         If you have already removed {dir}, start the node and pin the record or grant the \
         key then.",
        dir = dir.display(),
    )
}

/// The `key_links_retired` refusal text for `found` (never empty): each
/// file, then the cure. The keys are listed first so the operator can note
/// them before anything is removed.
pub fn key_links_retired_message(app_root: &Path, found: &[RetiredKeyLink]) -> String {
    let dir = retired_key_links_dir(app_root);
    let listed: Vec<String> = found
        .iter()
        .map(|link| format!("  - {}", link.describe()))
        .collect();
    format!(
        "{KEY_LINKS_RETIRED}: {dir} holds {count} key link file(s). Key links no longer join a \
         key to an owner, and none of these grants anything:\n{list}\n{cure}",
        dir = dir.display(),
        count = found.len(),
        list = listed.join("\n"),
        cure = key_links_retired_cure(app_root),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plant(app_root: &Path, relative: &str, text: &str) {
        let path = retired_key_links_dir(app_root).join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    const LINK: &str = "# ryeos:signed:2026-01-01T00:00:00Z:x:y:z\n{\"schema_version\":1,\
        \"id\":\"aa\",\"received_at\":\"2026-01-01T00:00:00Z\",\"link\":{\"body\":{\
        \"key\":\"fp:11\",\"principal\":\"pid:v1:22\",\"not_after\":\"2027-01-01T00:00:00Z\"}}}";

    #[test]
    fn an_absent_or_empty_directory_holds_no_retired_link() {
        let root = tempfile::tempdir().unwrap();
        assert!(retired_key_links(root.path()).unwrap().is_empty());
        std::fs::create_dir_all(retired_key_links_dir(root.path())).unwrap();
        assert!(retired_key_links(root.path()).unwrap().is_empty());
    }

    #[test]
    fn a_link_a_tombstone_and_an_unreadable_file_are_each_listed() {
        let root = tempfile::tempdir().unwrap();
        plant(root.path(), "aa.json", LINK);
        plant(
            root.path(),
            "revoked/bb.json",
            "{\"link_id\":\"bb\",\"revoked_at\":\"2026-02-01T00:00:00Z\"}",
        );
        plant(root.path(), "cc.json", "not json");
        let found = retired_key_links(root.path()).unwrap();
        assert_eq!(found.len(), 3);
        assert_eq!(
            found[0].file,
            RetiredKeyLinkFile::Link {
                key: "fp:11".into(),
                principal: "pid:v1:22".into(),
                not_after: "2027-01-01T00:00:00Z".into(),
            }
        );
        assert!(matches!(
            found[1].file,
            RetiredKeyLinkFile::Unreadable { .. }
        ));
        assert_eq!(
            found[2].file,
            RetiredKeyLinkFile::Tombstone {
                link_id: "bb".into(),
                revoked_at: "2026-02-01T00:00:00Z".into(),
            }
        );
        let message = key_links_retired_message(root.path(), &found);
        assert!(message.starts_with("key_links_retired: "), "{message}");
        assert!(message.contains("key fp:11 joined to pid:v1:22, until 2027-01-01T00:00:00Z"));
        assert!(message.contains("withdrawal of link bb"));
        assert!(message.contains("cc.json: could not be read"));
        // The keys come before the cure, and the stopped order before the other.
        let listed = message.find("fp:11").unwrap();
        let pin = message.find("ryeos trust principal pin").unwrap();
        let already = message.find("If you have already removed").unwrap();
        assert!(listed < pin && pin < already, "{message}");
    }
}
