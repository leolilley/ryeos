//! Reading one role item at the moment of a check. Nothing is cached: each
//! read resolves the role's file, verifies its signature and returns its body,
//! so a role re-signed a moment ago is the role the next check reads.
//!
//! A role found in two spaces is refused as ambiguous rather than letting one
//! shadow the other. A node-space role counts only when the node's own key
//! signed it and its bytes are the ones the node's authority log head records
//! ([`NodeRoleRecord`]), so a change to one goes through the node and the
//! capability it checks, and an older copy the node also signed, put back,
//! counts for nothing; a bundle's role counts under the bundle's publisher
//! trust.

use std::path::PathBuf;

use crate::canonical_ref::CanonicalRef;
use crate::contracts::{ItemSpace, LogicalProject, LogicalProjectAbsence};
use crate::engine::Engine;

/// The kind role items are.
pub const ROLE_KIND: &str = "role";

/// What the node's authority log head records of the role files in the
/// node's own space, read at each call: no copy is kept, so a role act is
/// seen by the next read after its append.
pub trait NodeRoleRecord: Send + Sync + std::fmt::Debug {
    /// The digest the current head records for the role file at `path`, or
    /// `None` when the head records no such file. An `Err` is a head that
    /// cannot be read or trusted, named.
    fn recorded(&self, path: &std::path::Path) -> Result<Option<String>, NodeRoleRecordError>;

    /// Whether the current head records a role file named `name` (any role
    /// extension) in the node's own space: one that must be there, so a read
    /// that finds it gone, or finds the name elsewhere, is refused.
    fn records_role(&self, name: &str) -> Result<bool, NodeRoleRecordError>;
}

/// Why a [`NodeRoleRecord`] gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeRoleRecordError {
    /// The head or log could not be read for a reason that is about what it
    /// holds; the cause is kept.
    Unreadable(String),
    /// The head or log could not be read because of an I/O failure of the
    /// machine at that moment, which a retry may clear; the cause is kept.
    Unavailable(String),
    /// The head was read and is not one the node signed.
    Untrusted(String),
    /// The head stands behind one this process already verified.
    Rollback { head_seq: u64, verified_seq: u64 },
}

/// A role item's verified body.
#[derive(Debug, Clone)]
pub struct RoleSource {
    pub path: PathBuf,
    pub space: ItemSpace,
    /// The body without its signature line, as YAML.
    pub body: serde_yaml::Value,
}

/// Why a role could not be read. Each has a code the refusal carries.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RoleSourceRefusal {
    #[error("no role `{name}` exists on this node")]
    Unknown { name: String },
    #[error("role `{name}` is defined twice: {first} and {second}")]
    Ambiguous {
        name: String,
        first: String,
        second: String,
    },
    #[error("role `{name}` at {file} is not loaded: {reason}")]
    Untrusted {
        name: String,
        file: String,
        reason: String,
    },
    #[error("role `{name}` could not be read: {reason}")]
    Unreadable { name: String, reason: String },
    /// The role's file could not be read for a reason that is not about the
    /// file: an I/O error that a retry may clear.
    #[error("role `{name}` is unavailable: {reason}")]
    Unavailable { name: String, reason: String },
    #[error("role `{name}` at {file} is not the file the node's authority log records: {reason}")]
    NotLogged {
        name: String,
        file: String,
        reason: String,
    },
    #[error(
        "role `{name}` was not read: the authority log's head stands at {head_seq}, behind {verified_seq} this node already verified"
    )]
    Rollback {
        name: String,
        head_seq: u64,
        verified_seq: u64,
    },
}

impl RoleSourceRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unknown { .. } => "role_unknown",
            Self::Ambiguous { .. } => "role_ambiguous",
            Self::Untrusted { .. } => "role_untrusted",
            Self::Unreadable { .. } => "role_unreadable",
            Self::Unavailable { .. } => "role_unavailable",
            Self::NotLogged { .. } => "node_space_role_not_logged",
            Self::Rollback { .. } => "authority_log_rollback",
        }
    }

    pub fn role(&self) -> &str {
        match self {
            Self::Unknown { name }
            | Self::Ambiguous { name, .. }
            | Self::Untrusted { name, .. }
            | Self::Unreadable { name, .. }
            | Self::Unavailable { name, .. }
            | Self::NotLogged { name, .. }
            | Self::Rollback { name, .. } => name,
        }
    }
}

impl Engine {
    /// Read role `name` from the node's own space and its installed bundles
    /// (never a project). `node_fingerprint` is the node's own key, the only
    /// signer a node-space role counts under.
    pub fn read_role(
        &self,
        name: &str,
        node_fingerprint: &str,
    ) -> Result<RoleSource, RoleSourceRefusal> {
        // Roles live in the node's own space as well as in bundles, so the
        // node-config root is added the way launch-config lookup adds it.
        let roots = self
            .launch_config_roots(&self.resolution_roots(
                None,
                LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            ))
            .map_err(|error| RoleSourceRefusal::Unreadable {
                name: name.to_owned(),
                reason: error.to_string(),
            })?;
        read_role_in(
            &self.kinds,
            &roots,
            &self.trust_store,
            name,
            node_fingerprint,
            self.node_role_record(),
        )
    }
}

/// `error`, a record that gave no answer for role `name` at `file`, as the
/// refusal it is: a read failure keeps its cause and is not a judgement of the
/// file; only a head that fails its signature says the file is not logged.
fn record_refusal(name: &str, file: String, error: NodeRoleRecordError) -> RoleSourceRefusal {
    match error {
        NodeRoleRecordError::Unreadable(cause) => RoleSourceRefusal::Unreadable {
            name: name.to_owned(),
            reason: format!("the node's authority log could not be read: {cause}"),
        },
        NodeRoleRecordError::Unavailable(cause) => RoleSourceRefusal::Unavailable {
            name: name.to_owned(),
            reason: format!("the node's authority log could not be read: {cause}"),
        },
        NodeRoleRecordError::Untrusted(reason) => RoleSourceRefusal::NotLogged {
            name: name.to_owned(),
            file,
            reason,
        },
        NodeRoleRecordError::Rollback {
            head_seq,
            verified_seq,
        } => RoleSourceRefusal::Rollback {
            name: name.to_owned(),
            head_seq,
            verified_seq,
        },
    }
}

/// Whether `error` is an I/O failure other than the file's absence: a
/// condition of the machine at that moment, not of the file.
pub fn is_io_failure(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|io| io.kind() != std::io::ErrorKind::NotFound)
}

/// The one role reader: `name` resolved through `roots` (the node-config
/// root and the installed bundles, no project), its signer judged against
/// `trust_store`, and a role in the node's own space compared with what
/// `logged` says the authority log's head records; with no record, a
/// node-space role is refused. The live engine and a stopped node both read
/// through it.
pub fn read_role_in(
    kinds: &crate::kind_registry::KindRegistry,
    roots: &crate::item_resolution::ResolutionRoots,
    trust_store: &crate::trust::TrustStore,
    name: &str,
    node_fingerprint: &str,
    logged: Option<&dyn NodeRoleRecord>,
) -> Result<RoleSource, RoleSourceRefusal> {
    let unreadable = |reason: String| RoleSourceRefusal::Unreadable {
        name: name.to_owned(),
        reason,
    };
    let Some(schema) = kinds.get(ROLE_KIND) else {
        return Err(RoleSourceRefusal::Unknown {
            name: name.to_owned(),
        });
    };
    let reference = CanonicalRef::parse(&format!("{ROLE_KIND}:{name}"))
        .map_err(|error| unreadable(error.to_string()))?;
    // A role file the log records that is not the one read (deleted, so the
    // name is not found or is found only outside the node's space) is refused
    // as not logged: the node's roles are what its log says they are.
    let missing_logged = |found: Option<&std::path::Path>| -> Result<(), RoleSourceRefusal> {
        let Some(logged) = logged else {
            return Ok(());
        };
        let not_logged = |reason: String| RoleSourceRefusal::NotLogged {
            name: name.to_owned(),
            file: found.map_or_else(String::new, |path| path.display().to_string()),
            reason,
        };
        let file = found.map_or_else(String::new, |path| path.display().to_string());
        if logged
            .records_role(name)
            .map_err(|error| record_refusal(name, file, error))?
        {
            return Err(not_logged(
                "the log records a role file of this name in the node's own space, and it is not there"
                    .to_owned(),
            ));
        }
        Ok(())
    };
    let resolved = match crate::item_resolution::resolve_item_full(roots, schema, &reference) {
        Ok(resolved) => resolved,
        Err(crate::error::EngineError::ItemNotFound { .. }) => {
            missing_logged(None)?;
            return Err(RoleSourceRefusal::Unknown {
                name: name.to_owned(),
            });
        }
        Err(error) => return Err(unreadable(error.to_string())),
    };
    if resolved.winner_space != ItemSpace::Node && resolved.shadowed.is_empty() {
        missing_logged(Some(&resolved.winner_path))?;
    }
    if let Some(other) = resolved.shadowed.first() {
        return Err(RoleSourceRefusal::Ambiguous {
            name: name.to_owned(),
            first: resolved.winner_path.display().to_string(),
            second: other.path.display().to_string(),
        });
    }
    let file = resolved.winner_path.display().to_string();
    let untrusted = |reason: String| RoleSourceRefusal::Untrusted {
        name: name.to_owned(),
        file: file.clone(),
        reason,
    };
    let content = match lillux::read_regular_file_bounded_no_follow(
        &resolved.winner_path,
        crate::item_resolution::MAX_ITEM_SOURCE_BYTES,
    ) {
        Ok(bytes) => String::from_utf8(bytes)
            .map_err(|error| unreadable(format!("the item is not UTF-8: {error}")))?,
        Err(error) if is_io_failure(&error) => {
            return Err(RoleSourceRefusal::Unavailable {
                name: name.to_owned(),
                reason: format!("{error:#}"),
            });
        }
        Err(error) => return Err(unreadable(format!("{error:#}"))),
    };
    let envelope = schema
        .spec_for(&resolved.matched_ext)
        .map(|spec| spec.signature.clone())
        .ok_or_else(|| unreadable(format!("no format for {}", resolved.matched_ext)))?;
    let header = crate::item_resolution::parse_signature_header(&content, &envelope)
        .ok_or_else(|| untrusted("it is not signed".to_owned()))?;
    if resolved.winner_space == ItemSpace::Node && header.signer_fingerprint != node_fingerprint {
        return Err(untrusted(
            "a role in the node's own space counts only when the node's key signed it".to_owned(),
        ));
    }
    if resolved.winner_space == ItemSpace::Node {
        let not_logged = |reason: String| RoleSourceRefusal::NotLogged {
            name: name.to_owned(),
            file: file.clone(),
            reason,
        };
        let logged = logged.ok_or_else(|| {
            not_logged("this reader holds no record of the node's authority log".to_owned())
        })?;
        let digest = lillux::cas::sha256_hex(content.as_bytes());
        match logged
            .recorded(&resolved.winner_path)
            .map_err(|error| record_refusal(name, file.clone(), error))?
        {
            Some(recorded) if recorded == digest => {}
            Some(recorded) => {
                return Err(not_logged(format!(
                    "the log records {recorded} and the file is {digest}"
                )));
            }
            None => {
                return Err(not_logged("the log records no such role file".to_owned()));
            }
        }
    }
    let context =
        crate::trust::SignerContext::new(resolved.winner_space, ROLE_KIND, roots.signer_project());
    let (class, _) =
        crate::trust::verify_item_signature(&content, &header, &envelope, trust_store, &context)
            .map_err(|error| untrusted(error.to_string()))?;
    if class != crate::contracts::TrustClass::Trusted {
        return Err(untrusted(format!(
            "its signer is {class:?} for kind role here"
        )));
    }
    let body = lillux::signature::strip_signature_lines_with_envelope(
        &content,
        &envelope.prefix,
        envelope.suffix.as_deref(),
    );
    let body = serde_yaml::from_str(&body).map_err(|error| unreadable(error.to_string()))?;
    Ok(RoleSource {
        path: resolved.winner_path,
        space: resolved.winner_space,
        body,
    })
}

#[cfg(test)]
#[path = "role_source_tests.rs"]
mod tests;

#[cfg(test)]
mod io_failure_tests {
    use super::is_io_failure;

    #[test]
    fn an_io_error_other_than_absence_is_a_failure_of_the_machine_not_of_the_file() {
        let io = |code| anyhow::Error::from(std::io::Error::from_raw_os_error(code));
        assert!(is_io_failure(&io(5).context("securely read the role")));
        assert!(!is_io_failure(&io(2).context("securely read the role")));
        assert!(!is_io_failure(&anyhow::anyhow!("not a regular file")));
    }
}
