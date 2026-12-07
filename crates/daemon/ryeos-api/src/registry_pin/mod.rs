//! The registry pin: where a node resolves `name@version` through a
//! registry's published index.
//!
//! A pin is a node-signed record at `<app_root>/.ryeos/node/registries/<name>.yaml`
//! naming the registry's base URL and the fingerprint of the node key that
//! signs its index. It is verified under this node's own key on every read,
//! like a remote pin. It grants nothing: the publisher pin, the node key pin
//! and every check of the pull still bind each byte. A pin only chooses where
//! a name is looked up.
//!
//! The registry name becomes a file stem, so it has a closed grammar that is
//! checked before the name forms any path.

mod high_water;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub use high_water::{Admission, admit_index, check_index, high_water_path};

#[cfg(test)]
mod tests;

/// Schema tag of the pin record.
pub const REGISTRY_PIN_SCHEMA: &str = "ryeos/registry-pin/v1";
/// Longest registry name, in bytes.
pub use ryeos_node::offline_operation::handlers::MAX_REGISTRY_NAME_BYTES;
/// Largest pin record read.
const MAX_REGISTRY_PIN_BYTES: u64 = 64 * 1024;
/// Mode of the pin directory and of each pin record.
const PIN_DIR_MODE: u32 = 0o700;
const PIN_FILE_MODE: u32 = 0o600;

/// Why a registry pin, or the index high-water, refused. Every variant has a
/// stable code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    #[error(
        "registry_name_invalid: a registry name is 1 to {MAX_REGISTRY_NAME_BYTES} bytes of \
         letters, digits, '-', '_' or '.', and does not start with '.'"
    )]
    NameInvalid,
    #[error(
        "registry_not_pinned: no registry named `{name}` is pinned on this node. Pin it with \
         the offline registry pin operation first"
    )]
    NotPinned { name: String },
    #[error("registry_pin_invalid: {path} {reason}. Delete the file and pin the registry again")]
    PinInvalid { path: PathBuf, reason: String },
    #[error(
        "registry_choice_required: name the registry with --from; {}",
        describe_pinned(pinned)
    )]
    ChoiceRequired { pinned: Vec<String> },
    #[error("registry_pin_unreadable: {path} cannot be read securely: {reason}")]
    PinUnreadable { path: PathBuf, reason: String },
    #[error("registry_pin_input_invalid: {0}")]
    PinInputInvalid(String),
    #[error("registry_pin_write_failed: {0}")]
    PinWriteFailed(String),
    #[error(
        "index_rollback_refused: registry `{name}` served index sequence {served}, below the \
         {seen} this node has already seen from it. Nothing was staged"
    )]
    IndexRollback {
        name: String,
        served: u64,
        seen: u64,
    },
    #[error(
        "index_equivocation_refused: registry `{name}` served index sequence {sequence} with \
         entries digest {served_digest}, but this node already saw sequence {sequence} with \
         entries digest {seen_digest}. One sequence names one set of entries; nothing was \
         staged"
    )]
    IndexEquivocation {
        name: String,
        sequence: u64,
        seen_digest: String,
        served_digest: String,
    },
    #[error(
        "index_high_water_unreadable: {path} is present but cannot be used ({reason}). The \
         high-water is never reset on its own; restore the file, or remove it to accept any \
         index from this registry again"
    )]
    HighWaterUnreadable { path: PathBuf, reason: String },
    #[error("index_high_water_write_failed: {0}")]
    HighWaterWriteFailed(String),
}

impl RegistryError {
    /// Stable machine code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NameInvalid => "registry_name_invalid",
            Self::NotPinned { .. } => "registry_not_pinned",
            Self::ChoiceRequired { .. } => "registry_choice_required",
            Self::PinInvalid { .. } => "registry_pin_invalid",
            Self::PinUnreadable { .. } => "registry_pin_unreadable",
            Self::PinInputInvalid(_) => "registry_pin_input_invalid",
            Self::PinWriteFailed(_) => "registry_pin_write_failed",
            Self::IndexRollback { .. } => "index_rollback_refused",
            Self::IndexEquivocation { .. } => "index_equivocation_refused",
            Self::HighWaterUnreadable { .. } => "index_high_water_unreadable",
            Self::HighWaterWriteFailed(_) => "index_high_water_write_failed",
        }
    }

    /// HTTP status of the refusal.
    pub fn status(&self) -> u16 {
        match self {
            Self::NameInvalid | Self::PinInputInvalid(_) => 400,
            Self::PinUnreadable { .. }
            | Self::PinWriteFailed(_)
            | Self::HighWaterUnreadable { .. }
            | Self::HighWaterWriteFailed(_) => 500,
            _ => 422,
        }
    }
}

fn describe_pinned(pinned: &[String]) -> String {
    if pinned.is_empty() {
        "no registry is pinned on this node".to_owned()
    } else {
        format!(
            "this node pins {} registries: {}",
            pinned.len(),
            pinned.join(", ")
        )
    }
}

/// A registry name is also a file stem: 1 to 64 bytes of `[A-Za-z0-9._-]`,
/// never starting with `.` (which also refuses `.` and `..`). Checked before
/// the name forms any path.
pub fn validate_registry_name(name: &str) -> Result<(), RegistryError> {
    if ryeos_node::offline_operation::handlers::is_registry_name(name) {
        Ok(())
    } else {
        Err(RegistryError::NameInvalid)
    }
}

/// A verified registry pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryPin {
    pub name: String,
    /// The registry node's base URL: scheme and host, no path.
    pub url: String,
    /// The registry node key fingerprint, 64 lowercase hex digits.
    pub node_fingerprint: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryPinRecord {
    schema: String,
    name: String,
    url: String,
    node_fingerprint: String,
}

/// Directory of the node-signed pin records.
pub fn registry_pins_dir(app_root: &Path) -> PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).registry_pins_dir()
}

/// Path of one registry's pin record. The name is checked first.
pub fn registry_pin_path(app_root: &Path, name: &str) -> Result<PathBuf, RegistryError> {
    validate_registry_name(name)?;
    Ok(registry_pins_dir(app_root).join(format!("{name}.yaml")))
}

/// The pin's URL is a canonical base URL (https, or http to loopback) with no
/// path: the pull builds every URL from the origin, so a path prefix would
/// silently be dropped.
fn check_url(url: &str) -> Result<(), String> {
    crate::remote::config::validate_url(url).map_err(|error| format!("{error:#}"))?;
    let parsed = url::Url::parse(url).map_err(|error| error.to_string())?;
    if !matches!(parsed.path(), "" | "/") {
        return Err("the registry URL must be a scheme and host with no path".to_owned());
    }
    Ok(())
}

fn strip_fingerprint(raw: &str) -> &str {
    raw.strip_prefix("fp:").unwrap_or(raw)
}

/// `typed_prefix` is `Some` when an operator typed the value, so the refusal
/// can name the lowercased form; a stored record gets only the parser's reason.
fn check_fingerprint(fingerprint: &str, typed_prefix: Option<&str>) -> Result<(), String> {
    let reason = match typed_prefix {
        Some(prefix) => crate::read_envelope::typed_fingerprint_refusal(fingerprint, prefix),
        None => lillux::crypto::Fingerprint::parse(fingerprint)
            .err()
            .map(|error| error.to_string()),
    };
    match reason {
        None => Ok(()),
        Some(reason) => Err(format!(
            "node_fingerprint must be 64 lowercase hex digits: {reason}"
        )),
    }
}

/// Write one registry's node-signed pin record, replacing any previous record
/// for the name. Callers must have admitted the operator. The directory is
/// created 0o700 and the record 0o600, whatever the umask. `.ryeos/node` must
/// already exist.
pub fn write_registry_pin(
    app_root: &Path,
    node_key: &lillux::crypto::SigningKey,
    name: &str,
    url: &str,
    node_fingerprint: &str,
) -> Result<PathBuf, RegistryError> {
    let path = registry_pin_path(app_root, name)?;
    check_url(url).map_err(RegistryError::PinInputInvalid)?;
    let fingerprint = strip_fingerprint(node_fingerprint);
    let prefix = if fingerprint.len() == node_fingerprint.len() {
        ""
    } else {
        "fp:"
    };
    check_fingerprint(fingerprint, Some(prefix)).map_err(RegistryError::PinInputInvalid)?;
    let record = RegistryPinRecord {
        schema: REGISTRY_PIN_SCHEMA.to_owned(),
        name: name.to_owned(),
        url: url.to_owned(),
        node_fingerprint: fingerprint.to_owned(),
    };
    let body = serde_yaml::to_string(&record)
        .map_err(|error| RegistryError::PinWriteFailed(format!("serialize the pin: {error}")))?;
    let signed = lillux::signature::sign_content(&body, node_key, "#", None);
    lillux::create_dir_exact_mode(&registry_pins_dir(app_root), PIN_DIR_MODE)
        .map_err(|error| RegistryError::PinWriteFailed(format!("{error:#}")))?;
    lillux::atomic_write_with_mode(&path, signed.as_bytes(), PIN_FILE_MODE).map_err(|error| {
        RegistryError::PinWriteFailed(format!("write {}: {error}", path.display()))
    })?;
    Ok(path)
}

/// Remove one registry's pin record. Returns whether a record was there; an
/// absent record is not an error, so a repeated removal converges. Callers
/// must have admitted the operator.
pub fn remove_registry_pin(app_root: &Path, name: &str) -> Result<bool, RegistryError> {
    let path = registry_pin_path(app_root, name)?;
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(RegistryError::PinWriteFailed(format!(
            "remove {}: {error}",
            path.display()
        ))),
    }
}

/// Apply `node.registry.pin` for a host: write the node-signed pin record
/// under the state lock. Shared by every host that links this crate.
pub fn apply_registry_pin(
    request: ryeos_node::offline_operation::RegistryPinWrite<'_>,
) -> anyhow::Result<serde_json::Value> {
    request
        .state_lock
        .ensure_protects_app_root(request.app_root)?;
    let path = write_registry_pin(
        request.app_root,
        request.node.signing_key(),
        request.name,
        request.url,
        request.node_fingerprint,
    )?;
    Ok(serde_json::json!({
        "registry": request.name,
        "url": request.url,
        "node_fingerprint": strip_fingerprint(request.node_fingerprint),
        "record": path,
    }))
}

/// Apply `node.registry.unpin` for a host: remove the pin record under the
/// state lock. The receipt says whether a record was removed.
pub fn apply_registry_unpin(
    request: ryeos_node::offline_operation::RegistryUnpin<'_>,
) -> anyhow::Result<serde_json::Value> {
    request
        .state_lock
        .ensure_protects_app_root(request.app_root)?;
    let removed = remove_registry_pin(request.app_root, request.name)?;
    Ok(serde_json::json!({
        "registry": request.name,
        "removed": removed,
    }))
}

/// One pin record that did not load, for the doctor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidRegistryPin {
    /// The file stem, or the file name when it is not a valid registry name.
    pub name: String,
    pub path: PathBuf,
    pub error: RegistryError,
}

/// Every pin record on this node, verified, and the records that did not
/// verify. Both lists are sorted by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistryPinsReport {
    pub pins: Vec<RegistryPin>,
    pub invalid: Vec<InvalidRegistryPin>,
}

impl RegistryPinsReport {
    /// Every name a record is held under, loaded or not, sorted.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .pins
            .iter()
            .map(|pin| pin.name.clone())
            .chain(self.invalid.iter().map(|entry| entry.name.clone()))
            .collect();
        names.sort();
        names
    }
}

/// Read every record in the pin directory. An absent directory is no pins. A
/// file whose stem is not a registry name, or that is not a `.yaml` file, is
/// listed as invalid, never read.
pub fn list_registry_pins(app_root: &Path) -> Result<RegistryPinsReport, RegistryError> {
    let dir = registry_pins_dir(app_root);
    if !dir.exists() {
        return Ok(RegistryPinsReport::default());
    }
    let node_key = ryeos_engine::trust::load_node_verifying_key(app_root).map_err(|error| {
        RegistryError::PinUnreadable {
            path: dir.clone(),
            reason: error.to_string(),
        }
    })?;
    list_registry_pins_under(app_root, &node_key)
}

/// [`list_registry_pins`] with the node's verifying key supplied.
pub fn list_registry_pins_under(
    app_root: &Path,
    node_key: &lillux::crypto::VerifyingKey,
) -> Result<RegistryPinsReport, RegistryError> {
    let dir = registry_pins_dir(app_root);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RegistryPinsReport::default());
        }
        Err(error) => {
            return Err(RegistryError::PinUnreadable {
                path: dir,
                reason: error.to_string(),
            });
        }
    };
    let mut report = RegistryPinsReport::default();
    for entry in entries {
        let entry = entry.map_err(|error| RegistryError::PinUnreadable {
            path: dir.clone(),
            reason: error.to_string(),
        })?;
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let stem = file_name
            .strip_suffix(".yaml")
            .filter(|stem| validate_registry_name(stem).is_ok());
        let Some(stem) = stem else {
            report.invalid.push(InvalidRegistryPin {
                name: file_name,
                path,
                error: RegistryError::NameInvalid,
            });
            continue;
        };
        match load_registry_pin_under(app_root, stem, node_key) {
            Ok(pin) => report.pins.push(pin),
            Err(error) => report.invalid.push(InvalidRegistryPin {
                name: stem.to_owned(),
                path,
                error,
            }),
        }
    }
    report.pins.sort_by(|a, b| a.name.cmp(&b.name));
    report.invalid.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(report)
}

/// The registry a pull by name resolves through: the one named, or, when none
/// is named, the only one pinned. With none or several pinned and none named,
/// `registry_choice_required` lists them.
pub fn choose_registry(app_root: &Path, named: Option<&str>) -> Result<String, RegistryError> {
    match named {
        Some(name) => choose_registry_in(&RegistryPinsReport::default(), Some(name)),
        None => choose_registry_in(&list_registry_pins(app_root)?, None),
    }
}

/// [`choose_registry`] over a listing already read. A named registry is
/// checked against the name grammar only; loading its pin refuses it if it
/// is not pinned. An unnamed choice takes the only record, and only when it
/// verified.
pub fn choose_registry_in(
    report: &RegistryPinsReport,
    named: Option<&str>,
) -> Result<String, RegistryError> {
    if let Some(name) = named {
        validate_registry_name(name)?;
        return Ok(name.to_owned());
    }
    match (report.pins.as_slice(), report.invalid.is_empty()) {
        ([only], true) => Ok(only.name.clone()),
        _ => Err(RegistryError::ChoiceRequired {
            pinned: report.names(),
        }),
    }
}

/// Load and verify one registry's pin under this node's own key. An absent
/// record is `registry_not_pinned`; a record whose signature or shape fails is
/// `registry_pin_invalid`.
pub fn load_registry_pin(app_root: &Path, name: &str) -> Result<RegistryPin, RegistryError> {
    let path = registry_pin_path(app_root, name)?;
    let node_key = ryeos_engine::trust::load_node_verifying_key(app_root).map_err(|error| {
        RegistryError::PinUnreadable {
            path: path.clone(),
            reason: error.to_string(),
        }
    })?;
    load_registry_pin_under(app_root, name, &node_key)
}

/// [`load_registry_pin`] with the node's verifying key supplied.
pub fn load_registry_pin_under(
    app_root: &Path,
    name: &str,
    node_key: &lillux::crypto::VerifyingKey,
) -> Result<RegistryPin, RegistryError> {
    let path = registry_pin_path(app_root, name)?;
    let bytes = lillux::read_optional_regular_file_bounded_no_follow(&path, MAX_REGISTRY_PIN_BYTES)
        .map_err(|error| RegistryError::PinUnreadable {
            path: path.clone(),
            reason: format!("{error:#}"),
        })?
        .ok_or_else(|| RegistryError::NotPinned {
            name: name.to_owned(),
        })?;
    parse_registry_pin(&path, &bytes, name, node_key)
}

fn parse_registry_pin(
    path: &Path,
    bytes: &[u8],
    name: &str,
    node_key: &lillux::crypto::VerifyingKey,
) -> Result<RegistryPin, RegistryError> {
    let invalid = |reason: String| RegistryError::PinInvalid {
        path: path.to_path_buf(),
        reason,
    };
    let body = ryeos_engine::trust::verify_node_signed_text(path, bytes, node_key)
        .map_err(|error| invalid(error.to_string()))?;
    let record: RegistryPinRecord = serde_yaml::from_str(&body)
        .map_err(|error| invalid(format!("does not match the registry pin shape: {error}")))?;
    if record.schema != REGISTRY_PIN_SCHEMA {
        return Err(invalid(format!(
            "declares schema `{}`, this node reads `{REGISTRY_PIN_SCHEMA}`",
            record.schema
        )));
    }
    if record.name != name {
        return Err(invalid(format!(
            "describes registry `{}` but is named `{name}.yaml`",
            record.name
        )));
    }
    check_url(&record.url).map_err(|reason| invalid(format!("has an unusable url: {reason}")))?;
    check_fingerprint(&record.node_fingerprint, None).map_err(invalid)?;
    Ok(RegistryPin {
        name: record.name,
        url: record.url,
        node_fingerprint: record.node_fingerprint,
    })
}
