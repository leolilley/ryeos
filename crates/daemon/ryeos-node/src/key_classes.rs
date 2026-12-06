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
}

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
                        slots,
                    }
                }
                None => RoleClass {
                    class: "unclassified".to_owned(),
                    source_kind: None,
                    slots,
                },
            },
            Err(code) => RoleClass {
                class: code,
                source_kind: None,
                slots: Vec::new(),
            },
        };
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
}
