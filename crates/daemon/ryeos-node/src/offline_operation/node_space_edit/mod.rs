//! Node-space role files edited by hand on a stopped node, judged at the
//! next start before the daemon serves.
//!
//! A role in the node's own space counts only under the node's key, so a
//! file edited by hand no longer loads. At start each such file must carry
//! an edit line signed by a holder of the role-change scope against the
//! authority log head the node stands at; the node then takes the edit as
//! one logged act and signs the file with its own key. A file with no edit
//! line, a line that does not verify or names another head, or a signer the
//! one check refuses stops the start, naming the file. There is no path
//! that accepts an edit and only marks it.

pub mod line;

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow};
use ryeos_node_runtime::act_applier::{Act, ActRefusal, Admission, Applier, FileWrite};
use ryeos_node_runtime::authority_log::AuthorityLog;
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy;
use ryeos_node_runtime::state_lock::HeldStateLock;

use crate::init::genesis::ROLE_CHANGE_SCOPE;

/// Where node-space role items live under the app root.
pub const NODE_ROLES_DIR: &str = ".ryeos/node/roles";

/// The log entry kind of an accepted role edit.
pub const ROLE_CHANGE_KIND: &str = "role_change";

/// Role files are small; anything larger is not a role.
const ROLE_FILE_MAX_BYTES: u64 = 1024 * 1024;

/// One edit the start accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedEdit {
    /// The file, relative to the app root.
    pub file: PathBuf,
    /// The log entry that records it.
    pub seq: u64,
    /// The fingerprint of the holder that signed it.
    pub signer: String,
}

/// Why the start refused an edited file. Each names the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditRefusal {
    Unsigned {
        file: String,
    },
    Invalid {
        file: String,
        reason: String,
    },
    NotGranted {
        file: String,
        capability: String,
        detail: String,
    },
}

impl std::fmt::Display for EditRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsigned { file } => write!(
                f,
                "{}: {file} was changed by hand and carries neither the node's signature nor a holder's edit line; sign the edit with `ryeos node sign-edit` or restore the file",
                self.code()
            ),
            Self::Invalid { file, reason } => write!(f, "{}: {file}: {reason}", self.code()),
            Self::NotGranted {
                file,
                capability,
                detail,
            } => write!(
                f,
                "{}: {file}: the signer may not use {capability}: {detail}",
                self.code()
            ),
        }
    }
}

impl std::error::Error for EditRefusal {}

impl EditRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unsigned { .. } => "node_space_edit_unsigned",
            Self::Invalid { .. } => "node_space_edit_invalid",
            Self::NotGranted { .. } => "node_space_edit_not_granted",
        }
    }
}

/// An edited file waiting to be judged.
struct Pending {
    relative: PathBuf,
    role: String,
    line: line::EditLine,
    body: String,
    digest: String,
}

/// Judge and take every hand-edited node-space role file of the node at
/// `app_root`, under the state lock `held`. Runs after the crash settle, so
/// the head it reads counts every logged act. A node with no edited file
/// reads no log.
pub(crate) fn settle_edits(
    app_root: &Path,
    node: &NodeIdentity,
    held: &dyn HeldStateLock,
) -> Result<Vec<AcceptedEdit>> {
    let pending = edited_files(app_root, node)?;
    if pending.is_empty() {
        return Ok(Vec::new());
    }
    let retention = AuthorityLogPolicy::load_offline(app_root, node)
        .ok()
        .map(|policy| policy.retention());
    let now = lillux::time::unix_secs_now();
    // The one read of the head: verified under the node key and against the
    // stored chain. A head that does not verify stops the start here.
    let head = {
        let log = AuthorityLog::open(
            app_root,
            held,
            node.signing_key(),
            ryeos_node_runtime::authority_log::FirstWindow(
                retention
                    .as_ref()
                    .map(|retention| retention.envelope_retention_secs),
            ),
            now,
        )?;
        log.head().map(line::head_token).ok_or_else(|| {
            anyhow!(EditRefusal::Invalid {
                file: pending[0].relative.display().to_string(),
                reason: "the node's authority log has no head, so no edit can name one".to_owned(),
            })
        })?
    };
    let keys_dir = super::envelope::authorized_keys_dir(app_root);
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .map_err(|error| anyhow!("load the node signer registry: {error}"))?;
    let mut judged = Vec::with_capacity(pending.len());
    for edit in pending {
        let file = edit.relative.display().to_string();
        if edit.line.head != head {
            return Err(anyhow!(EditRefusal::Invalid {
                file,
                reason: format!(
                    "the edit was signed against log head {}, and the log stands at {head}: it is stale or replayed; sign it again",
                    edit.line.head
                ),
            }));
        }
        let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
            &edit.line.fingerprint,
            &keys_dir,
            node,
        )?
        .ok_or_else(|| {
            anyhow!(EditRefusal::NotGranted {
                file: file.clone(),
                capability: ROLE_CHANGE_SCOPE.to_owned(),
                detail: format!("{} holds no grant on this node", edit.line.fingerprint),
            })
        })?;
        edit.line
            .verify(&edit.body, &grant.public_key)
            .map_err(|reason| anyhow!(EditRefusal::Invalid { file, reason }))?;
        judged.push((edit, grant));
    }
    let applier = Applier {
        app_root,
        held,
        node_key: node.signing_key(),
        retention: retention.as_ref(),
        now,
    };
    let mut accepted = Vec::with_capacity(judged.len());
    for (edit, grant) in judged {
        let file = edit.relative.display().to_string();
        let actor = ryeos_node_runtime::identity::identity_of_key(&trust, &edit.line.fingerprint)
            .map_err(|error| {
            anyhow!(EditRefusal::NotGranted {
                file: file.clone(),
                capability: ROLE_CHANGE_SCOPE.to_owned(),
                detail: format!("{error:#}"),
            })
        })?;
        let signed = lillux::signature::sign_content(
            &edit.body,
            node.signing_key(),
            line::COMMENT_PREFIX,
            None,
        );
        let act = Act {
            kind: ROLE_CHANGE_KIND.to_owned(),
            actor,
            subject: None,
            act: serde_json::json!({
                "role": edit.role,
                "edit": {
                    "signer": edit.line.fingerprint,
                    "signed_at": edit.line.time,
                    "head": edit.line.head,
                    "content": edit.line.content,
                },
            }),
            writes: vec![FileWrite::put(
                edit.relative.clone(),
                signed.into_bytes(),
                Some(edit.digest.clone()),
            )],
        };
        let envelope = applier
            .apply(
                Admission::Offline {
                    authorized_keys_dir: &keys_dir,
                    node,
                    grant: &grant,
                    scope: ROLE_CHANGE_SCOPE,
                    // The file was put on this node's own disk.
                    local_socket: true,
                },
                act,
            )
            .map_err(|refusal| match refusal {
                ActRefusal::Failed(error) => error,
                ActRefusal::Refused { code, detail } => anyhow!(EditRefusal::NotGranted {
                    file,
                    capability: ROLE_CHANGE_SCOPE.to_owned(),
                    detail: format!("{code}: {detail}"),
                }),
                other => anyhow!("{other}"),
            })?;
        accepted.push(AcceptedEdit {
            file: edit.relative,
            seq: envelope.seq,
            signer: edit.line.fingerprint,
        });
    }
    Ok(accepted)
}

/// What `ryeos node sign-edit` wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEdit {
    pub file: PathBuf,
    pub head: String,
    pub signer: String,
}

/// Put `key`'s edit line on the node-space role file `file` of the stopped
/// node at `app_root`, against the head its authority log stands at. A
/// signature line already on the file (the node's, or an earlier edit's) is
/// replaced; the rest of the file is what is signed. The node judges the
/// edit at its next start.
pub fn sign_edit_file(
    app_root: &Path,
    file: &Path,
    key: &lillux::crypto::Ed25519SigningKey,
    signed_at: &str,
) -> Result<SignedEdit> {
    let roles = std::fs::canonicalize(app_root.join(NODE_ROLES_DIR)).with_context(|| {
        format!(
            "the node at {} has no node-space role directory",
            app_root.display()
        )
    })?;
    let parent = file
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = file
        .file_name()
        .context("the file to sign names no file")?
        .to_owned();
    if std::fs::canonicalize(parent)? != roles
        || !matches!(
            Path::new(&name).extension().and_then(|ext| ext.to_str()),
            Some("yaml" | "yml")
        )
    {
        anyhow::bail!(
            "{} is not a role file in the node's own space ({})",
            file.display(),
            roles.display()
        );
    }
    let target = roles.join(&name);
    let bytes = lillux::read_regular_file_bounded_no_follow(&target, ROLE_FILE_MAX_BYTES)?;
    let text = String::from_utf8(bytes).context("the role file is not UTF-8")?;
    let body = match line::split(&text) {
        Some((_, body)) => body.to_owned(),
        None => {
            let (first, rest) = text.split_once('\n').unwrap_or((&text, ""));
            if lillux::signature::parse_signature_line(first, line::COMMENT_PREFIX, None).is_some()
            {
                rest.to_owned()
            } else {
                text.clone()
            }
        }
    };
    let node_key = NodeIdentity::load_public_identity(
        &ryeos_engine::trust::node_public_identity_path(app_root),
    )?
    .verified_key()?
    .1;
    let log = AuthorityLog::open_read(app_root, &node_key)?;
    let head = log.head().map(line::head_token).context(
        "the node's authority log has no head yet, so there is nothing to sign an edit against",
    )?;
    lillux::atomic_write(&target, line::sign(&body, key, &head, signed_at).as_bytes())
        .map_err(|error| anyhow!("write {}: {error}", target.display()))?;
    Ok(SignedEdit {
        file: target,
        head,
        signer: lillux::signature::compute_fingerprint(&key.public_key()),
    })
}

/// The role files in the node's own space whose node signature does not
/// verify, in path order. A file with no edit line refuses here.
fn edited_files(app_root: &Path, node: &NodeIdentity) -> Result<Vec<Pending>> {
    let directory = app_root.join(NODE_ROLES_DIR);
    let read = match std::fs::read_dir(&directory) {
        Ok(read) => read,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", directory.display()));
        }
    };
    let mut names = Vec::new();
    for item in read {
        let name = item?.file_name().to_string_lossy().into_owned();
        let role = name
            .strip_suffix(".yaml")
            .or_else(|| name.strip_suffix(".yml"));
        if let Some(role) = role {
            names.push((name.clone(), role.to_owned()));
        }
    }
    names.sort();
    let mut pending = Vec::new();
    for (name, role) in names {
        let relative = Path::new(NODE_ROLES_DIR).join(&name);
        let file = relative.display().to_string();
        let bytes = lillux::read_regular_file_bounded_no_follow(
            &app_root.join(&relative),
            ROLE_FILE_MAX_BYTES,
        )
        .map_err(|error| {
            anyhow!(EditRefusal::Invalid {
                file: file.clone(),
                reason: format!("it cannot be read as a regular file: {error:#}"),
            })
        })?;
        let digest = lillux::cas::sha256_hex(&bytes);
        let text = String::from_utf8(bytes).map_err(|_| {
            anyhow!(EditRefusal::Invalid {
                file: file.clone(),
                reason: "it is not UTF-8".to_owned(),
            })
        })?;
        if node_signed(&text, node) {
            continue;
        }
        let Some((line, body)) = line::split(&text) else {
            return Err(anyhow!(EditRefusal::Unsigned { file }));
        };
        pending.push(Pending {
            relative,
            role,
            line,
            body: body.to_owned(),
            digest,
        });
    }
    Ok(pending)
}

/// Whether `text` carries the node's own valid item signature.
fn node_signed(text: &str, node: &NodeIdentity) -> bool {
    lillux::signature::verified_leading_body(
        lillux::signature::envelope::LineDomain::Item,
        text,
        line::COMMENT_PREFIX,
        None,
        node.verifying_key(),
        node.fingerprint(),
    )
    .is_ok()
}

#[cfg(test)]
mod tests;
