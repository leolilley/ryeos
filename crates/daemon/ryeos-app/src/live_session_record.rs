//! What a live worker session's record says.
//!
//! A live session writes the operator's own checkout directly. RyeOS pins no
//! base, retains no candidate and moves no head, and it neither measures nor
//! attributes the changes. The record says exactly that, says whether `.ryeos/`
//! was writable and how the worker was enclosed, and, at the end, lists every
//! signed `.ryeos/` item under the writable namespaces whose signature no longer
//! verifies. On a host that does not enforce the enclosure the record itself
//! carries the plain statement [`UNCONFINED_STATEMENT`].

use std::path::{Path, PathBuf};

use serde::Serialize;

/// The statement a live session's record carries when the worker was not
/// enclosed by an enforcing host class.
pub const UNCONFINED_STATEMENT: &str = "this worker ran as the node's user against your checkout";

/// The live write namespace that covers the whole project.
pub const PROJECT_NAMESPACE: &str = "project";

/// Most `.ryeos/` entries one end-of-session walk visits.
pub const MAX_WALKED_AI_ENTRIES: usize = 20_000;

/// Most unsigned items one record lists; a longer list is cut and says so.
pub const MAX_RECORDED_UNSIGNED_ITEMS: usize = 1_000;

/// How the worker was enclosed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LiveSessionEnclosure {
    /// The run's host class and isolation mode enforce the enclosure.
    Enforced { host_class: String, mode: String },
    /// The run's host class and isolation mode do not enforce it.
    NotEnforced { host_class: String, mode: String },
    /// No host class was recorded for the run.
    Unmeasured,
}

/// What RyeOS says about the changes a live session made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveChangesAccount {
    /// RyeOS did not measure the changes and does not attribute them.
    UnmeasuredUnattributed,
}

/// One signed `.ryeos/` item whose signature no longer verifies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnsignedAiItem {
    /// The item's path relative to the checkout root.
    pub path: PathBuf,
}

/// The honest record of one live session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveSessionRecord {
    pub project_mode: &'static str,
    /// Always absent: a live session pins no base.
    pub base_snapshot_hash: Option<String>,
    /// Always absent: a live session retains no candidate.
    pub candidate_snapshot_hash: Option<String>,
    /// Always absent: a live session moves no head.
    pub head: Option<String>,
    pub changes: LiveChangesAccount,
    pub ai_writable: bool,
    pub enclosure: LiveSessionEnclosure,
    /// [`UNCONFINED_STATEMENT`] unless the enclosure was enforced.
    pub statement: Option<&'static str>,
    pub unsigned_ai_items: Vec<UnsignedAiItem>,
    /// Whether the walk or the list hit its bound.
    pub unsigned_ai_items_truncated: bool,
}

impl LiveSessionRecord {
    pub fn new(ai_writable: bool, enclosure: LiveSessionEnclosure) -> Self {
        let statement = match enclosure {
            LiveSessionEnclosure::Enforced { .. } => None,
            LiveSessionEnclosure::NotEnforced { .. } | LiveSessionEnclosure::Unmeasured => {
                Some(UNCONFINED_STATEMENT)
            }
        };
        Self {
            project_mode: "live",
            base_snapshot_hash: None,
            candidate_snapshot_hash: None,
            head: None,
            changes: LiveChangesAccount::UnmeasuredUnattributed,
            ai_writable,
            enclosure,
            statement,
            unsigned_ai_items: Vec::new(),
            unsigned_ai_items_truncated: false,
        }
    }

    /// Record, one entry per item, every signed `.ryeos/` item under the
    /// writable namespaces whose signature no longer verifies.
    pub fn record_unsigned_ai_items(&mut self, walk: UnsignedAiWalk) {
        self.unsigned_ai_items = walk.items;
        self.unsigned_ai_items_truncated = walk.truncated;
    }
}

/// The result of one bounded walk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnsignedAiWalk {
    pub items: Vec<UnsignedAiItem>,
    pub truncated: bool,
}

/// Walk `.ryeos/<namespace>` under `checkout` for every writable namespace and
/// list each file that carries a signature and no longer verifies.
/// `verification` answers `Some(true)` for a signed file that verifies,
/// `Some(false)` for one that does not, and `None` for a file that carries no
/// signature (not a signed item). Symbolic links are never followed. The
/// walk is bounded by [`MAX_WALKED_AI_ENTRIES`] and the list by
/// [`MAX_RECORDED_UNSIGNED_ITEMS`].
pub fn unsigned_ai_items(
    checkout: &Path,
    writable_namespaces: &[String],
    verification: impl Fn(&str) -> Option<bool>,
) -> UnsignedAiWalk {
    let mut walk = UnsignedAiWalk::default();
    let mut visited = 0usize;
    let ai = checkout.join(ryeos_engine::AI_DIR);
    // `project` is the whole project namespace: every `.ryeos/` item is
    // writable. Any other namespace is its own `.ryeos/<namespace>` subtree.
    let mut pending: Vec<PathBuf> = writable_namespaces
        .iter()
        .filter(|namespace| {
            !namespace.is_empty()
                && Path::new(namespace.as_str())
                    .components()
                    .all(|component| matches!(component, std::path::Component::Normal(_)))
        })
        .map(|namespace| {
            if namespace == PROJECT_NAMESPACE {
                ai.clone()
            } else {
                ai.join(namespace)
            }
        })
        .collect();
    pending.sort();
    pending.dedup();
    if pending.contains(&ai) {
        pending = vec![ai.clone()];
    }
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            visited += 1;
            if visited > MAX_WALKED_AI_ENTRIES {
                walk.truncated = true;
                return walk;
            }
            let path = entry.path();
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.is_dir() {
                pending.push(path);
                continue;
            }
            if !metadata.is_file() {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            if verification(&text) == Some(false) {
                if walk.items.len() == MAX_RECORDED_UNSIGNED_ITEMS {
                    walk.truncated = true;
                    return walk;
                }
                walk.items.push(UnsignedAiItem {
                    path: path
                        .strip_prefix(checkout)
                        .map(Path::to_path_buf)
                        .unwrap_or(path),
                });
            }
        }
    }
    walk.items.sort_by(|left, right| left.path.cmp(&right.path));
    walk
}

/// Whether `text` is a signed item that still verifies: `Some(true)` when
/// its signature line's content hash matches the content, `Some(false)` when
/// it does not (the item was changed after signing), and `None` when it
/// carries no signature line. Only the content hash is compared: an edited
/// item is caught without the trust store, and an unedited one is not judged
/// for its signer here.
pub fn signed_item_verifies(text: &str) -> Option<bool> {
    const ENVELOPES: [(&str, Option<&str>); 3] = [("#", None), ("//", None), ("<!--", Some("-->"))];
    let head: Vec<&str> = text.lines().take(2).collect();
    for (prefix, suffix) in ENVELOPES {
        let Some(header) = head
            .iter()
            .find_map(|line| lillux::signature::parse_signature_line(line, prefix, suffix))
        else {
            continue;
        };
        let actual = lillux::signature::content_hash_after_signature(text, prefix, suffix, true)?;
        return Some(actual == header.content_hash);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_live_record_claims_no_base_candidate_or_head_and_says_unmeasured() {
        let record = LiveSessionRecord::new(true, LiveSessionEnclosure::Unmeasured);
        let value = serde_json::to_value(&record).unwrap();
        assert_eq!(value["project_mode"], "live");
        assert!(value["base_snapshot_hash"].is_null());
        assert!(value["candidate_snapshot_hash"].is_null());
        assert!(value["head"].is_null());
        assert_eq!(value["changes"], "unmeasured_unattributed");
        assert_eq!(value["ai_writable"], true);
        assert_eq!(value["enclosure"]["kind"], "unmeasured");
        assert_eq!(value["statement"], UNCONFINED_STATEMENT);
    }

    #[test]
    fn only_an_enforced_enclosure_drops_the_unconfined_statement() {
        let enforced = LiveSessionRecord::new(
            false,
            LiveSessionEnclosure::Enforced {
                host_class: "hosted".to_owned(),
                mode: "enforce".to_owned(),
            },
        );
        assert_eq!(enforced.statement, None);
        let open = LiveSessionRecord::new(
            false,
            LiveSessionEnclosure::NotEnforced {
                host_class: "local".to_owned(),
                mode: "disabled".to_owned(),
            },
        );
        assert_eq!(open.statement, Some(UNCONFINED_STATEMENT));
    }

    #[test]
    fn the_project_namespace_walks_every_ai_item_and_a_real_signature_is_checked() {
        let checkout = tempfile::tempdir().unwrap();
        let key = lillux::crypto::SigningKey::from_bytes(&[7_u8; 32]);
        let signed = lillux::signature::sign_content("name: demo\n", &key, "#", None);
        let config = checkout.path().join(".ryeos/config/demo");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(config.join("intact.yaml"), &signed).unwrap();
        std::fs::write(config.join("edited.yaml"), format!("{signed}extra: true\n")).unwrap();
        assert_eq!(signed_item_verifies(&signed), Some(true));
        assert_eq!(signed_item_verifies("plain: true\n"), None);
        let walk = unsigned_ai_items(
            checkout.path(),
            &[PROJECT_NAMESPACE.to_owned()],
            signed_item_verifies,
        );
        assert_eq!(
            walk.items,
            vec![UnsignedAiItem {
                path: PathBuf::from(".ryeos/config/demo/edited.yaml")
            }]
        );
    }

    #[test]
    fn each_changed_signed_ai_item_is_recorded_once_and_unsigned_files_are_not() {
        let checkout = tempfile::tempdir().unwrap();
        let tools = checkout.path().join(".ryeos/tools/acme");
        std::fs::create_dir_all(&tools).unwrap();
        std::fs::write(tools.join("intact.py"), "# signed ok\n").unwrap();
        std::fs::write(tools.join("edited.py"), "# signed changed\n").unwrap();
        std::fs::write(tools.join("plain.py"), "print(1)\n").unwrap();
        let outside = checkout.path().join(".ryeos/config");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("edited.yaml"), "# signed changed\n").unwrap();
        let verification = |text: &str| {
            if text.contains("signed ok") {
                Some(true)
            } else if text.contains("signed changed") {
                Some(false)
            } else {
                None
            }
        };
        let walk = unsigned_ai_items(
            checkout.path(),
            &["tools".to_owned(), "../escape".to_owned()],
            verification,
        );
        assert_eq!(
            walk.items,
            vec![UnsignedAiItem {
                path: PathBuf::from(".ryeos/tools/acme/edited.py")
            }]
        );
        assert!(!walk.truncated);
        let mut record = LiveSessionRecord::new(true, LiveSessionEnclosure::Unmeasured);
        record.record_unsigned_ai_items(walk);
        assert_eq!(record.unsigned_ai_items.len(), 1);
    }
}
