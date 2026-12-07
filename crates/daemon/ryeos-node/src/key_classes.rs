//! The protection class each of a node's keys achieved.
//!
//! A key file's slot list says how it opens: a `password` slot is an
//! operator's unlock; a `supplied_secret` slot is a secret the platform (or a
//! local file) holds, which counts as `platform_held`. Hardware sealing is a
//! seal slot this build does not have, so it is reported `unavailable`; a node
//! is never refused for lacking it unless its signed `key_custody` policy
//! names it for a role the host cannot meet. A key held only in memory is not
//! a file and so is not found here.
//!
//! The report reads the files' own headers. It needs no unlock and opens no
//! key.

use std::collections::BTreeMap;
use std::path::Path;

use ryeos_node_runtime::node_policy::sections::key_custody::{
    KeyCustodyAchieved, KeyRole, StorageClass,
};
use serde::Serialize;

/// What a build without a seal slot reports for hardware sealing.
pub const HARDWARE_SEALED_UNAVAILABLE: &str = "unavailable";

/// The class of a key file from its slot kinds, or `None` when no slot kind
/// is a known one. A file with both a password slot and a supplied-secret
/// slot opens without a person, so it is `platform_held`.
pub fn class_of_slots(slot_kinds: &[String]) -> Option<StorageClass> {
    let password = slot_kinds.iter().any(|kind| kind == "password");
    let supplied = slot_kinds.iter().any(|kind| kind == "supplied_secret");
    match (password, supplied) {
        (_, true) => Some(StorageClass::PlatformHeld),
        (true, false) => Some(StorageClass::OperatorUnlocked),
        (false, false) => None,
    }
}

/// One role's report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoleClass {
    /// `hardware_sealed`, `operator_unlocked`, `platform_held` or
    /// `memory_only`; or `absent` (this node holds no such key file),
    /// `unclassified` (no known slot) or a refusal code of the file (for
    /// example `key_file_plain_refused`).
    pub class: String,
    /// For `platform_held`, where the secret comes from: `local_file` or
    /// `platform`, as recorded at init; `unrecorded` when none was.
    pub source_kind: Option<String>,
    /// Both slot kinds present means the platform secret alone opens it.
    pub slots: Vec<String>,
    /// What the class means for who can use the key, when it is not obvious.
    pub note: Option<&'static str>,
    /// `available` when the key file has a password slot, so a person can
    /// unlock it (`ryeos node unlock` for the node's identity key) even where
    /// a platform slot also opens it; `absent` otherwise. Read from the clear
    /// header; nothing is unsealed.
    pub person_unlock: &'static str,
}

/// A role whose key file has a password slot.
pub const PERSON_UNLOCK_AVAILABLE: &str = "available";
/// A role whose key file has no password slot (or no key file).
pub const PERSON_UNLOCK_ABSENT: &str = "absent";

/// Whether slot kinds include a password slot, as the report words it.
pub fn person_unlock_of_slots(slot_kinds: &[String]) -> &'static str {
    if slot_kinds.iter().any(|kind| kind == "password") {
        PERSON_UNLOCK_AVAILABLE
    } else {
        PERSON_UNLOCK_ABSENT
    }
}

/// What a platform held operator key means: the platform that holds the
/// secret that opens it can sign as the operator.
pub const PLATFORM_HELD_OPERATOR_NOTE: &str =
    "the host platform's secret store can sign as this node's operator";

/// The classes a node achieved, role by role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyClassReport {
    pub roles: BTreeMap<String, RoleClass>,
    pub hardware_sealed: &'static str,
    /// No role of this node uses `memory_only` unless its report row says so.
    pub memory_only_roles: Vec<String>,
}

fn header_of(path: &Path) -> Result<Vec<String>, String> {
    let bytes = match lillux::read_optional_regular_file_bounded_no_follow(
        path,
        lillux::crypto::key_file::MAX_KEY_FILE_BYTES,
    ) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Err("absent".to_owned()),
        Err(error) => return Err(format!("unreadable: {error:#}")),
    };
    match lillux::crypto::key_file::read_header(&bytes) {
        Ok(header) => Ok(header.slot_kinds),
        Err(error) => Err(error.code().to_owned()),
    }
}

/// Discover the classes of the node, operator, authoring and vault keys under
/// `app_root`, and the achieved classes a `key_custody` policy judges. A file
/// that is absent or not a key file is reported but not judged.
pub fn discover(app_root: &Path) -> (KeyClassReport, KeyCustodyAchieved) {
    let root = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf());
    let source_kind = match crate::platform_unlock::recorded_source(app_root) {
        Ok(Some(record)) => record.kind.as_str().to_owned(),
        _ => "unrecorded".to_owned(),
    };
    let vault = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault")
        .join("private_key.pem");
    let files = [
        (KeyRole::Identity, root.node_signing_key_path()),
        (KeyRole::Vault, vault),
        (KeyRole::Authoring, root.authoring_signing_key_path()),
        (KeyRole::Operator, root.operator_signing_key_path()),
    ];
    let mut roles = BTreeMap::new();
    let mut achieved = KeyCustodyAchieved::default();
    for (role, path) in files {
        let entry = match header_of(&path) {
            Ok(slots) => match class_of_slots(&slots) {
                Some(class) => {
                    achieved.roles.insert(role, class);
                    RoleClass {
                        class: class.as_str().to_owned(),
                        source_kind: (class == StorageClass::PlatformHeld)
                            .then(|| source_kind.clone()),
                        person_unlock: person_unlock_of_slots(&slots),
                        slots,
                        note: None,
                    }
                }
                None => RoleClass {
                    class: "unclassified".to_owned(),
                    source_kind: None,
                    person_unlock: person_unlock_of_slots(&slots),
                    slots,
                    note: None,
                },
            },
            Err(code) => RoleClass {
                class: code,
                source_kind: None,
                slots: Vec::new(),
                note: None,
                person_unlock: PERSON_UNLOCK_ABSENT,
            },
        };
        let mut entry = entry;
        if role == KeyRole::Operator && entry.class == StorageClass::PlatformHeld.as_str() {
            entry.note = Some(PLATFORM_HELD_OPERATOR_NOTE);
        }
        roles.insert(role.as_str().to_owned(), entry);
    }
    (
        KeyClassReport {
            roles,
            hardware_sealed: HARDWARE_SEALED_UNAVAILABLE,
            memory_only_roles: Vec::new(),
        },
        achieved,
    )
}

/// Keys generated at start for the roles whose signed `key_custody` need is
/// `memory_only` alone. Each is a fresh random Ed25519 key that exists only in
/// this process's memory: nothing here writes a file, and a restart makes new
/// ones. Dropping the set drops the keys.
pub struct MemoryOnlyKeys {
    keys: BTreeMap<KeyRole, lillux::crypto::SigningKey>,
}

impl MemoryOnlyKeys {
    /// The roles the policy accepts `memory_only` and nothing else for.
    pub fn roles_of(
        policy: &ryeos_node_runtime::node_policy::sections::key_custody::KeyCustodyPolicy,
    ) -> Vec<KeyRole> {
        KeyRole::ALL
            .into_iter()
            .filter(|role| policy.accepted_for_role(*role) == [StorageClass::MemoryOnly])
            .collect()
    }

    /// Generate one key per role the policy needs held only in memory.
    pub fn generate_for(
        policy: &ryeos_node_runtime::node_policy::sections::key_custody::KeyCustodyPolicy,
    ) -> Self {
        Self {
            keys: Self::roles_of(policy)
                .into_iter()
                .map(|role| (role, lillux::crypto::generate_signing_key()))
                .collect(),
        }
    }

    /// The roles holding a generated key.
    pub fn roles(&self) -> Vec<KeyRole> {
        self.keys.keys().copied().collect()
    }

    /// The generated key of `role`, if the policy needed one.
    pub fn key(&self, role: KeyRole) -> Option<&lillux::crypto::SigningKey> {
        self.keys.get(&role)
    }
}

/// Mark the roles that hold a generated in-memory key in a discovered report:
/// their class is `memory_only` and they are judged as such, whatever a file
/// under the app root says.
pub fn apply_memory_only(
    report: &mut KeyClassReport,
    achieved: &mut KeyCustodyAchieved,
    held: &MemoryOnlyKeys,
) {
    for role in held.roles() {
        achieved.roles.insert(role, StorageClass::MemoryOnly);
        report.roles.insert(
            role.as_str().to_owned(),
            RoleClass {
                class: StorageClass::MemoryOnly.as_str().to_owned(),
                source_kind: None,
                slots: Vec::new(),
                note: None,
                person_unlock: PERSON_UNLOCK_ABSENT,
            },
        );
        report.memory_only_roles.push(role.as_str().to_owned());
    }
}

/// Judge what the node achieved against its signed `key_custody` policy.
/// Refuses `key_custody_below_policy`, naming every role below its need;
/// nothing else is refused.
pub fn require_policy_met(
    policy: &ryeos_node_runtime::node_policy::sections::key_custody::KeyCustodyPolicy,
    achieved: &KeyCustodyAchieved,
) -> anyhow::Result<()> {
    let unmet = policy.judge(achieved);
    if unmet.is_empty() {
        return Ok(());
    }
    let named = unmet
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ");
    // Each line already leads with the typed code.
    anyhow::bail!("{named}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use lillux::crypto::key_file::{self, KeyFileAlgorithm, SlotSpec};

    fn kinds(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn a_password_slot_is_operator_unlocked_and_a_supplied_secret_is_platform_held() {
        assert_eq!(
            class_of_slots(&kinds(&["password"])),
            Some(StorageClass::OperatorUnlocked)
        );
        assert_eq!(
            class_of_slots(&kinds(&["supplied_secret"])),
            Some(StorageClass::PlatformHeld)
        );
        // A secret that opens the file with no person present makes it
        // platform held even when a password slot is also there.
        assert_eq!(
            class_of_slots(&kinds(&["password", "supplied_secret"])),
            Some(StorageClass::PlatformHeld)
        );
        assert_eq!(class_of_slots(&kinds(&["tpm2"])), None);
        assert_eq!(class_of_slots(&[]), None);
    }

    #[test]
    fn each_class_is_reported_with_hardware_sealing_unavailable_and_the_source_kind() {
        let dir = tempfile::tempdir().unwrap();
        let app_root = dir.path();
        let root = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf());
        let identity = root.node_signing_key_path();
        let operator = root.operator_signing_key_path();
        let authoring = root.authoring_signing_key_path();
        for path in [&identity, &operator, &authoring] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        }
        key_file::create_path(
            &identity,
            KeyFileAlgorithm::Ed25519,
            &[1u8; 32],
            "node",
            &[SlotSpec::supplied_secret([9u8; 32])],
        )
        .unwrap();
        key_file::create_path(
            &operator,
            KeyFileAlgorithm::Ed25519,
            &[2u8; 32],
            "operator",
            &[SlotSpec::password(b"a password")],
        )
        .unwrap();
        std::fs::write(
            &authoring,
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let (report, achieved) = discover(app_root);
        assert_eq!(report.hardware_sealed, "unavailable");
        assert!(report.memory_only_roles.is_empty());
        assert_eq!(report.roles["identity"].class, "platform_held");
        assert_eq!(
            report.roles["identity"].source_kind.as_deref(),
            Some("unrecorded")
        );
        assert_eq!(report.roles["operator"].class, "operator_unlocked");
        assert_eq!(report.roles["operator"].source_kind, None);
        assert_eq!(report.roles["operator"].note, None);
        assert_eq!(report.roles["authoring"].class, "key_file_plain_refused");
        assert_eq!(report.roles["vault"].class, "absent");
        // Only the files that classify are judged.
        assert_eq!(
            achieved.roles.get(&KeyRole::Identity),
            Some(&StorageClass::PlatformHeld)
        );
        assert_eq!(
            achieved.roles.get(&KeyRole::Operator),
            Some(&StorageClass::OperatorUnlocked)
        );
        assert!(!achieved.roles.contains_key(&KeyRole::Authoring));
        assert!(!achieved.roles.contains_key(&KeyRole::Vault));
    }

    #[test]
    fn person_unlock_is_available_only_for_a_key_file_with_a_password_slot() {
        let dir = tempfile::tempdir().unwrap();
        let root = ryeos_engine::roots::RuntimeRoot::new(dir.path().to_path_buf());
        let identity = root.node_signing_key_path();
        let authoring = root.authoring_signing_key_path();
        for path in [&identity, &authoring] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        }
        // Both slots: still platform held (the weaker slot decides), and a
        // person can unlock it.
        key_file::create_path(
            &identity,
            KeyFileAlgorithm::Ed25519,
            &[5u8; 32],
            "node",
            &[
                SlotSpec::supplied_secret([6u8; 32]),
                SlotSpec::password(b"a node key password"),
            ],
        )
        .unwrap();
        key_file::create_path(
            &authoring,
            KeyFileAlgorithm::Ed25519,
            &[7u8; 32],
            "node",
            &[SlotSpec::supplied_secret([6u8; 32])],
        )
        .unwrap();
        let (report, _) = discover(dir.path());
        assert_eq!(report.roles["identity"].class, "platform_held");
        assert_eq!(report.roles["identity"].person_unlock, "available");
        assert_eq!(report.roles["authoring"].class, "platform_held");
        assert_eq!(report.roles["authoring"].person_unlock, "absent");
        assert_eq!(report.roles["vault"].person_unlock, "absent");
        let text = serde_json::to_value(&report).unwrap();
        assert_eq!(text["roles"]["identity"]["person_unlock"], "available");
        assert_eq!(text["roles"]["authoring"]["person_unlock"], "absent");
    }

    #[test]
    fn a_memory_only_role_gets_a_generated_key_and_no_file_is_written() {
        use ryeos_node_runtime::node_policy::sections::key_custody::KeyCustodyPolicy;
        let dir = tempfile::tempdir().unwrap();
        let mut body = KeyCustodyPolicy::as_shipped().to_value();
        body["roles"]["authoring"] = serde_json::json!(["memory_only"]);
        let policy = KeyCustodyPolicy::from_value(&body).unwrap();
        // The shipped policy names memory_only for no role.
        assert!(MemoryOnlyKeys::roles_of(&KeyCustodyPolicy::as_shipped()).is_empty());
        assert_eq!(MemoryOnlyKeys::roles_of(&policy), [KeyRole::Authoring]);

        let before = std::fs::read_dir(dir.path()).unwrap().count();
        let held = MemoryOnlyKeys::generate_for(&policy);
        let again = MemoryOnlyKeys::generate_for(&policy);
        assert_eq!(held.roles(), [KeyRole::Authoring]);
        assert!(held.key(KeyRole::Identity).is_none());
        // Fresh at every start: two generations differ.
        assert_ne!(
            held.key(KeyRole::Authoring).unwrap().to_bytes(),
            again.key(KeyRole::Authoring).unwrap().to_bytes()
        );
        let (mut report, mut achieved) = discover(dir.path());
        apply_memory_only(&mut report, &mut achieved, &held);
        assert_eq!(report.roles["authoring"].class, "memory_only");
        assert_eq!(report.memory_only_roles, ["authoring"]);
        assert_eq!(
            achieved.roles.get(&KeyRole::Authoring),
            Some(&StorageClass::MemoryOnly)
        );
        require_policy_met(&policy, &achieved).unwrap();
        // Nothing was written anywhere under the app root.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), before);
        assert!(
            !ryeos_engine::roots::RuntimeRoot::new(dir.path().to_path_buf())
                .authoring_signing_key_path()
                .exists()
        );
    }

    #[test]
    fn a_class_below_the_policys_need_is_refused_typed_and_a_met_need_passes() {
        use ryeos_node_runtime::node_policy::sections::key_custody::KeyCustodyPolicy;
        let policy = KeyCustodyPolicy::as_shipped();
        let mut achieved = KeyCustodyAchieved::default();
        achieved
            .roles
            .insert(KeyRole::Identity, StorageClass::PlatformHeld);
        achieved
            .roles
            .insert(KeyRole::Operator, StorageClass::OperatorUnlocked);
        require_policy_met(&policy, &achieved).unwrap();
        achieved
            .roles
            .insert(KeyRole::Identity, StorageClass::MemoryOnly);
        let message = format!("{:#}", require_policy_met(&policy, &achieved).unwrap_err());
        assert!(message.starts_with("key_custody_below_policy"), "{message}");
        assert!(message.contains("identity"), "{message}");
    }

    #[test]
    fn a_platform_held_operator_key_says_the_platform_can_sign_as_the_operator() {
        let dir = tempfile::tempdir().unwrap();
        let operator = ryeos_engine::roots::RuntimeRoot::new(dir.path().to_path_buf())
            .operator_signing_key_path();
        std::fs::create_dir_all(operator.parent().unwrap()).unwrap();
        key_file::create_path(
            &operator,
            KeyFileAlgorithm::Ed25519,
            &[4u8; 32],
            "operator",
            &[SlotSpec::supplied_secret([8u8; 32])],
        )
        .unwrap();
        let (report, _) = discover(dir.path());
        assert_eq!(report.roles["operator"].class, "platform_held");
        let note = report.roles["operator"].note.expect("a plain-words note");
        assert!(note.contains("can sign as this node's operator"), "{note}");
        let text = serde_json::to_string(&report).unwrap();
        assert!(
            text.contains("host platform's secret store can sign"),
            "{text}"
        );
    }
}
