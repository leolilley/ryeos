//! When the `launch_trust` admission stops being in force.
//!
//! The node policy section `launch_trust` lets an operator admit project work
//! no pinned key vouches for (a well-formed header whose hash matches its
//! body) for launch. That is only sound while the operator is
//! the one party who has ever acted on the node: the project tree the work
//! comes from is then the operator's own. The admission therefore ends by
//! itself, whatever the signed policy still says, once the node's own
//! records show another party:
//!
//! * an admission token was ever issued (token files are never deleted, so
//!   any `*.toml` or `*.claimed` entry counts);
//! * a principal record is pinned that does not hold the operator's key, or
//!   any pin was ever withdrawn;
//! * an authorized-key grant exists for a key other than the operator's, or
//!   any grant for another key was ever withdrawn. The node's own grant is
//!   the one exception, and only while it is exactly the file the node's
//!   genesis wrote, as the authority log's first entries place it: a node
//!   made by `ryeos init` holds it from the start, and it is not another
//!   party. A grant for the
//!   node's key that changed since (a re-issue, a wider role, a top-up) or a
//!   node with no genesis record (one set up before the authority log)
//!   counts as another party, so the admission stays ended there.
//!
//! Every check reads node state on disk under the app root on each call and
//! fails closed: anything that cannot be read, verified or recognised ends the
//! admission. A second writer of the project tree leaves no node-side trace
//! and is not checked.

use std::fmt;
use std::path::Path;

use lillux::PinnedEntryType;
use ryeos_engine::trust::{
    PRINCIPAL_PIN_REVOKED_DIR, PrincipalPinEntry, load_node_verifying_key, load_principal_pins,
    principal_pins_dir,
};

use crate::admission_token::admission_tokens_dir;
use crate::grant_revocation::{GrantTombstone, revocations_dir};
use crate::operator_identity::OperatorPublicIdentity;

const MAX_TOMBSTONE_BYTES: u64 = 64 * 1024;
const MAX_GRANT_BYTES: u64 = 1024 * 1024;

/// Why the `launch_trust` admission is no longer in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmitEnd {
    /// An admission token was issued at some point.
    TokenIssued,
    /// A principal record other than the operator's own is pinned, or a pin
    /// was withdrawn.
    ForeignPrincipalRecord,
    /// A grant for a key other than the operator's exists or was withdrawn.
    ForeignGrant,
    /// Node state needed for the check could not be read or recognised.
    Unreadable { what: String },
}

impl AdmitEnd {
    /// A stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TokenIssued => "launch_trust_admit_ended_token_issued",
            Self::ForeignPrincipalRecord => "launch_trust_admit_ended_foreign_principal",
            Self::ForeignGrant => "launch_trust_admit_ended_foreign_grant",
            Self::Unreadable { .. } => "launch_trust_admit_ended_unreadable",
        }
    }
}

impl fmt::Display for AdmitEnd {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            Self::TokenIssued => "an admission token has been issued".to_owned(),
            Self::ForeignPrincipalRecord => {
                "a principal record other than the operator's is pinned, or a pin was withdrawn"
                    .to_owned()
            }
            Self::ForeignGrant => {
                "an authorized-key grant for a key other than the operator's exists or was withdrawn"
                    .to_owned()
            }
            Self::Unreadable { what } => {
                format!("node state needed to check it could not be read: {what}")
            }
        };
        write!(
            formatter,
            "the launch_trust admission has ended ({}): {reason}; to restore a single-operator \
             node's admission, set `admit: {{}}` with `ryeos node policy-apply launch_trust` and \
             admit again only when the node holds only the operator's history",
            self.code()
        )
    }
}

/// The first reason the admission is no longer in force, or `None` while the
/// node holds only the operator's history.
pub fn admit_end(app_root: &Path, authorized_keys_dir: &Path) -> Option<AdmitEnd> {
    let operator = match OperatorPublicIdentity::load(app_root) {
        Ok(operator) => operator,
        Err(error) => return Some(unreadable("operator identity", error)),
    };
    let node_key = match load_node_verifying_key(app_root) {
        Ok(key) => key,
        Err(error) => return Some(unreadable("node verifying key", error)),
    };
    admit_end_for(
        app_root,
        authorized_keys_dir,
        operator.fingerprint(),
        &node_key,
    )
}

fn admit_end_for(
    app_root: &Path,
    authorized_keys_dir: &Path,
    operator_fingerprint: &str,
    node_key: &lillux::crypto::PublicKey,
) -> Option<AdmitEnd> {
    settle(tokens_end(app_root))
        .or_else(|| settle(principals_end(app_root, operator_fingerprint, node_key)))
        .or_else(|| {
            settle(
                genesis_node_grant(app_root, authorized_keys_dir, node_key).and_then(|own| {
                    grants_end(authorized_keys_dir, operator_fingerprint, own.as_deref())
                }),
            )
        })
}

/// The node's own fingerprint when its grant file is, byte for byte, the grant
/// the node's genesis wrote; `None` when the node has no genesis record, the
/// file is missing, or the log does not place that file's digest among its
/// genesis entries. The genesis entries are the log's first
/// `1 + holders` entries (the node's own first), a count the signed genesis
/// record gives and retention never removes; the digest is found by the log's
/// grant position, which reads the live entry or the checkpoint's retained
/// item, so the answer holds after the body window and the envelope window
/// have both passed. An unreadable log or record is an error, so the
/// admission ends.
fn genesis_node_grant(
    app_root: &Path,
    grants: &Path,
    node_key: &lillux::crypto::PublicKey,
) -> Result<Option<String>, String> {
    let fingerprint = lillux::signature::compute_fingerprint(node_key);
    let genesis = crate::node_genesis::read_node_genesis(app_root, node_key)
        .map_err(|error| format!("node genesis record: {error:#}"))?;
    let Some(genesis) = genesis else {
        return Ok(None);
    };
    let file = grants.join(format!("{fingerprint}.toml"));
    let Ok(bytes) = lillux::read_regular_file_bounded_no_follow(&file, MAX_GRANT_BYTES) else {
        return Ok(None);
    };
    let log = crate::authority_log::AuthorityLog::open_read(app_root, node_key)
        .map_err(|error| format!("authority log: {error:#}"))?;
    let placed = log
        .grant_position(&lillux::cas::sha256_hex(&bytes))
        .map_err(|error| format!("authority log: {error:#}"))?;
    let genesis_entries = 1 + genesis.holders.len() as u64;
    Ok(placed
        .is_some_and(|(seq, _)| seq <= genesis_entries)
        .then_some(fingerprint))
}

fn unreadable(what: &str, error: impl fmt::Display) -> AdmitEnd {
    AdmitEnd::Unreadable {
        what: format!("{what}: {error}"),
    }
}

fn settle(outcome: Result<Option<AdmitEnd>, String>) -> Option<AdmitEnd> {
    match outcome {
        Ok(end) => end,
        Err(what) => Some(AdmitEnd::Unreadable { what }),
    }
}

/// Every entry of `directory` with its name and type; a missing directory
/// has none. A name that is not UTF-8 is an error.
fn entries(directory: &Path) -> Result<Vec<(String, PinnedEntryType)>, String> {
    let failed = |error: anyhow::Error| format!("{}: {error:#}", directory.display());
    let Some(pinned) = lillux::PinnedDirectory::open(directory).map_err(failed)? else {
        return Ok(Vec::new());
    };
    pinned
        .entries_no_follow()
        .map_err(failed)?
        .into_iter()
        .map(|entry| {
            let name = entry.name.into_string().map_err(|name| {
                format!(
                    "{}: entry name {name:?} is not valid UTF-8",
                    directory.display()
                )
            })?;
            Ok((name, entry.entry_type))
        })
        .collect()
}

fn tokens_end(app_root: &Path) -> Result<Option<AdmitEnd>, String> {
    let directory = admission_tokens_dir(app_root);
    let mut issued = false;
    for (name, entry_type) in entries(&directory)? {
        let stem = name
            .strip_suffix(".toml")
            .or_else(|| name.strip_suffix(".claimed"));
        let recognised =
            entry_type == PinnedEntryType::Regular && stem.is_some_and(lillux::valid_hash);
        if !recognised {
            return Err(format!(
                "{}: `{name}` is not an admission token file",
                directory.display()
            ));
        }
        issued = true;
    }
    Ok(issued.then_some(AdmitEnd::TokenIssued))
}

/// Whether any pin names a record that does not hold the operator's key.
fn any_foreign_pin(pins: &[PrincipalPinEntry], operator_fingerprint: &str) -> bool {
    let operator_key = format!("fp:{operator_fingerprint}");
    pins.iter()
        .any(|pin| pin.record.key_state(&operator_key).is_none())
}

fn principals_end(
    app_root: &Path,
    operator_fingerprint: &str,
    node_key: &lillux::crypto::PublicKey,
) -> Result<Option<AdmitEnd>, String> {
    let revoked = principal_pins_dir(app_root).join(PRINCIPAL_PIN_REVOKED_DIR);
    if !entries(&revoked)?.is_empty() {
        return Ok(Some(AdmitEnd::ForeignPrincipalRecord));
    }
    let pins = load_principal_pins(app_root, node_key).map_err(|error| error.to_string())?;
    Ok(any_foreign_pin(&pins, operator_fingerprint).then_some(AdmitEnd::ForeignPrincipalRecord))
}

fn grants_end(
    grants: &Path,
    operator_fingerprint: &str,
    unchanged_node_grant: Option<&str>,
) -> Result<Option<AdmitEnd>, String> {
    let operator_key = format!("fp:{operator_fingerprint}");
    let mut foreign = false;
    for (name, entry_type) in entries(grants)? {
        let stem = name.strip_suffix(".toml");
        if entry_type != PinnedEntryType::Regular || stem.is_none() {
            return Err(format!(
                "{}: `{name}` is not a `<fingerprint>.toml` grant file",
                grants.display()
            ));
        }
        foreign |= stem != Some(operator_fingerprint) && stem != unchanged_node_grant;
    }
    let tombstones = revocations_dir(grants);
    for (name, entry_type) in entries(&tombstones)? {
        if entry_type != PinnedEntryType::Regular || !name.ends_with(".toml") {
            return Err(format!(
                "{}: `{name}` is not a revocation tombstone file",
                tombstones.display()
            ));
        }
        let bytes = lillux::read_regular_file_bounded_no_follow(
            &tombstones.join(&name),
            MAX_TOMBSTONE_BYTES,
        )
        .map_err(|error| format!("{}/{name}: {error:#}", tombstones.display()))?;
        let text = String::from_utf8(bytes)
            .map_err(|_| format!("{}/{name}: not valid UTF-8", tombstones.display()))?;
        let tombstone: GrantTombstone = toml::from_str(&text)
            .map_err(|error| format!("{}/{name}: {error}", tombstones.display()))?;
        foreign |=
            tombstone.fingerprint != operator_fingerprint && tombstone.fingerprint != operator_key;
    }
    Ok(foreign.then_some(AdmitEnd::ForeignGrant))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lillux::crypto::Ed25519SigningKey;
    use ryeos_engine::roots::RuntimeRoot;
    use ryeos_engine::trust::{
        PrincipalEventKind, principal_record_for_tests, write_principal_pin,
    };

    fn key(byte: u8) -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed(&[byte; 32])
    }

    fn fingerprint_of(key: &Ed25519SigningKey) -> String {
        lillux::signature::compute_fingerprint(&key.public_key())
    }

    fn hash(byte: u8) -> String {
        lillux::sha256_hex(&[byte])
    }

    fn plant(directory: &Path, name: &str, body: &str) {
        std::fs::create_dir_all(directory).unwrap();
        std::fs::write(directory.join(name), body).unwrap();
    }

    fn check(app_root: &Path, operator: &Ed25519SigningKey) -> Option<AdmitEnd> {
        let grants = RuntimeRoot::new(app_root.to_path_buf()).authorized_keys_dir();
        admit_end_for(
            app_root,
            &grants,
            &fingerprint_of(operator),
            &key(9).public_key(),
        )
    }

    #[test]
    fn a_node_with_no_records_has_no_end() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(check(root.path(), &key(1)), None);
    }

    #[test]
    fn an_unclaimed_or_claimed_token_ends_it() {
        for name in [format!("{}.toml", hash(1)), format!("{}.claimed", hash(1))] {
            let root = tempfile::tempdir().unwrap();
            plant(&admission_tokens_dir(root.path()), &name, "x = 1\n");
            assert_eq!(check(root.path(), &key(1)), Some(AdmitEnd::TokenIssued));
        }
    }

    #[test]
    fn an_unrecognised_token_entry_ends_it_as_unreadable() {
        let root = tempfile::tempdir().unwrap();
        plant(&admission_tokens_dir(root.path()), "stray.txt", "");
        assert!(matches!(
            check(root.path(), &key(1)),
            Some(AdmitEnd::Unreadable { .. })
        ));
    }

    #[test]
    fn the_operators_own_grant_does_not_end_it_and_another_grant_does() {
        let root = tempfile::tempdir().unwrap();
        let operator = key(1);
        let grants = RuntimeRoot::new(root.path().to_path_buf()).authorized_keys_dir();
        plant(&grants, &format!("{}.toml", fingerprint_of(&operator)), "");
        assert_eq!(check(root.path(), &operator), None);
        plant(&grants, &format!("{}.toml", hash(2)), "");
        assert_eq!(check(root.path(), &operator), Some(AdmitEnd::ForeignGrant));
    }

    #[test]
    fn a_grant_for_the_nodes_key_with_no_genesis_record_ends_it() {
        let root = tempfile::tempdir().unwrap();
        let operator = key(1);
        let grants = RuntimeRoot::new(root.path().to_path_buf()).authorized_keys_dir();
        plant(&grants, &format!("{}.toml", fingerprint_of(&operator)), "");
        plant(&grants, &format!("{}.toml", fingerprint_of(&key(9))), "");
        assert_eq!(check(root.path(), &operator), Some(AdmitEnd::ForeignGrant));
    }

    #[test]
    fn a_foreign_grant_in_a_configured_directory_ends_it_and_one_in_the_default_does_not() {
        let root = tempfile::tempdir().unwrap();
        let operator = key(1);
        let configured = root.path().join("configured-grants");
        let default = RuntimeRoot::new(root.path().to_path_buf()).authorized_keys_dir();
        let node_key = key(9).public_key();
        let ended = |directory: &Path| {
            admit_end_for(
                root.path(),
                directory,
                &fingerprint_of(&operator),
                &node_key,
            )
        };
        plant(
            &configured,
            &format!("{}.toml", fingerprint_of(&operator)),
            "",
        );
        assert_eq!(ended(&configured), None);
        // A grant in the default directory is not what a node configured with
        // another directory authenticates against.
        plant(&default, &format!("{}.toml", hash(2)), "");
        assert_eq!(ended(&configured), None);
        plant(&configured, &format!("{}.toml", hash(3)), "");
        assert_eq!(ended(&configured), Some(AdmitEnd::ForeignGrant));
    }

    #[test]
    fn an_unrecognised_grant_entry_ends_it_as_unreadable() {
        let root = tempfile::tempdir().unwrap();
        let grants = RuntimeRoot::new(root.path().to_path_buf()).authorized_keys_dir();
        plant(&grants, "notes.md", "");
        assert!(matches!(
            check(root.path(), &key(1)),
            Some(AdmitEnd::Unreadable { .. })
        ));
    }

    fn tombstone_for(fingerprint: &str) -> String {
        format!(
            "schema_version = 1\nfingerprint = \"{fingerprint}\"\ngrant_digest = \"{}\"\n\
             revoked_at = \"2026-01-01T00:00:00Z\"\nrevoked_by = \"fp:{fingerprint}\"\n\
             reason = \"test\"\n",
            hash(3)
        )
    }

    #[test]
    fn a_tombstone_for_another_key_ends_it_and_one_for_the_operator_does_not() {
        let root = tempfile::tempdir().unwrap();
        let operator = key(1);
        let grants = RuntimeRoot::new(root.path().to_path_buf()).authorized_keys_dir();
        let tombstones = revocations_dir(&grants);
        plant(
            &tombstones,
            &format!("{}.toml", hash(3)),
            &tombstone_for(&fingerprint_of(&operator)),
        );
        assert_eq!(check(root.path(), &operator), None);
        plant(
            &tombstones,
            &format!("{}.toml", hash(4)),
            &tombstone_for(&hash(5)),
        );
        assert_eq!(check(root.path(), &operator), Some(AdmitEnd::ForeignGrant));
    }

    #[test]
    fn a_malformed_tombstone_ends_it_as_unreadable() {
        let root = tempfile::tempdir().unwrap();
        let grants = RuntimeRoot::new(root.path().to_path_buf()).authorized_keys_dir();
        plant(
            &revocations_dir(&grants),
            &format!("{}.toml", hash(3)),
            "}{",
        );
        assert!(matches!(
            check(root.path(), &key(1)),
            Some(AdmitEnd::Unreadable { .. })
        ));
    }

    fn pin_record(root: &Path, record_root: &Ed25519SigningKey, added: &[&Ed25519SigningKey]) {
        let events: Vec<(PrincipalEventKind, &Ed25519SigningKey, &Ed25519SigningKey)> = added
            .iter()
            .map(|subject| (PrincipalEventKind::AddKey, record_root, *subject))
            .collect();
        let record = principal_record_for_tests(record_root, &events);
        write_principal_pin(root, &key(9), &record, &hash(7)).unwrap();
    }

    #[test]
    fn the_operators_own_pinned_record_does_not_end_it_even_with_extra_keys() {
        let root = tempfile::tempdir().unwrap();
        let operator = key(1);
        let extra = key(2);
        pin_record(root.path(), &operator, &[&extra]);
        assert_eq!(check(root.path(), &operator), None);
    }

    #[test]
    fn another_principals_pinned_record_ends_it() {
        let root = tempfile::tempdir().unwrap();
        let operator = key(1);
        pin_record(root.path(), &key(3), &[]);
        assert_eq!(
            check(root.path(), &operator),
            Some(AdmitEnd::ForeignPrincipalRecord)
        );
    }

    #[test]
    fn any_pin_tombstone_ends_it() {
        let root = tempfile::tempdir().unwrap();
        plant(
            &principal_pins_dir(root.path()).join(PRINCIPAL_PIN_REVOKED_DIR),
            &format!("{}.json", hash(8)),
            "{}",
        );
        assert_eq!(
            check(root.path(), &key(1)),
            Some(AdmitEnd::ForeignPrincipalRecord)
        );
    }

    #[test]
    fn an_unverifiable_pin_store_ends_it_as_unreadable() {
        let root = tempfile::tempdir().unwrap();
        plant(
            &principal_pins_dir(root.path()),
            &format!("{}.pin.json", hash(8)),
            "not signed",
        );
        assert!(matches!(
            check(root.path(), &key(1)),
            Some(AdmitEnd::Unreadable { .. })
        ));
    }

    #[test]
    fn the_end_names_its_code_and_the_restore() {
        let text = AdmitEnd::TokenIssued.to_string();
        assert!(
            text.contains("launch_trust_admit_ended_token_issued"),
            "{text}"
        );
        assert!(
            text.contains("ryeos node policy-apply launch_trust"),
            "{text}"
        );
        assert!(text.contains("admit: {}"), "{text}");
    }
}
