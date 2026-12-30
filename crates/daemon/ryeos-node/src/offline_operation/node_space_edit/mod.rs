//! Node-space role and policy files changed on a stopped node, judged at
//! the next start before the daemon serves ([`policy`] for the policy
//! generation).
//!
//! The log's signed head records the node-space role files as the node last
//! wrote them. At start every role file must be the one the head records,
//! or carry an edit line signed by a holder of the role-change scope against
//! the head the node stands at; the node then takes the edit as one logged
//! act and signs the file with its own key. A file that differs from the
//! head with no edit line (a hand edit, an older version the node once
//! signed, a file added or removed), a line that does not verify or names
//! another head, or a signer the one check refuses stops the start, naming
//! the file. There is no path that accepts a change and only marks it.

pub mod host_resources;
#[cfg(test)]
mod host_resources_tests;
pub mod line;
pub mod policy;
#[cfg(test)]
pub(in crate::offline_operation) mod policy_tests;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow};
use ryeos_node_runtime::act_applier::{Act, ActRefusal, Admission, Applier, FileWrite};
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy;
use ryeos_node_runtime::startup_refusal::StartupRefused;
use ryeos_node_runtime::state_lock::HeldStateLock;

use crate::init::genesis::ROLE_CHANGE_SCOPE;

pub use ryeos_node_runtime::authority_log::node_roles::NODE_ROLES_DIR;
use ryeos_node_runtime::authority_log::node_roles::{ROLE_FILE_MAX_BYTES, is_role_file_name};

/// The log entry kind of an accepted role edit.
pub const ROLE_CHANGE_KIND: &str = "role_change";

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
    /// Role files that are not the ones the log's head records and carry no
    /// edit line: changed, added or removed without an act.
    NotLogged {
        files: Vec<String>,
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
    /// Policy files that are not the ones the log's head records: edited
    /// with no request the node took, put back from an older generation,
    /// added or removed.
    PolicyNotLogged {
        files: Vec<String>,
    },
}

impl std::fmt::Display for EditRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotLogged { files } => write!(
                f,
                "{}: {} differ from the role files the node's authority log records, and carry no holder's edit line: sign an edit with `ryeos node sign-edit`, or restore the file the node last wrote (a file that is missing is one the log records)",
                self.code(),
                files.join(", ")
            ),
            Self::PolicyNotLogged { files } => write!(
                f,
                "{}: {} differ from the policy files the node's authority log records: queue an edit of a member with `ryeos node sign-edit` (a policy-apply request the start judges), or restore the file the node last published (a file that is missing is one the log records)",
                self.code(),
                files.join(", ")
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

/// The start's refusal of what a file says, carried so the daemon stops its
/// supervisor and leaves the next explicit start free to retry. Every edit
/// refusal is about a file's content, never about reading it.
pub(super) fn refused(refusal: EditRefusal) -> anyhow::Error {
    anyhow::Error::new(StartupRefused::from_error(refusal.code(), refusal))
}

impl EditRefusal {
    /// The refusal inside an error from this module, whether carried as a
    /// start refusal or bare.
    pub fn of(error: &anyhow::Error) -> Option<&Self> {
        StartupRefused::find(error)
            .and_then(StartupRefused::cause::<Self>)
            .or_else(|| error.chain().find_map(|cause| cause.downcast_ref::<Self>()))
    }
}

impl EditRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotLogged { .. } => "node_space_role_not_logged",
            Self::Invalid { .. } => "node_space_edit_invalid",
            Self::NotGranted { .. } => "node_space_edit_not_granted",
            Self::PolicyNotLogged { .. } => "node_space_policy_not_logged",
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

/// Check the node-space role files of the node at `app_root` against the
/// verified head, then judge and take each one that carries an edit line,
/// under the state lock `held`. Runs after the crash settle, so the head it
/// reads counts every logged act.
pub(crate) fn settle_edits(
    app_root: &Path,
    node: &NodeIdentity,
    held: &dyn HeldStateLock,
) -> Result<Vec<AcceptedEdit>> {
    let retention = AuthorityLogPolicy::load_offline(app_root, node)
        .ok()
        .map(|policy| policy.retention());
    let now = lillux::time::unix_secs_now();
    let applier = Applier {
        authorized_keys_dir: None,
        app_root,
        held,
        node_key: node.signing_key(),
        retention: retention.as_ref(),
        now,
    };
    // The one read of the head: verified under the node key and against the
    // stored chain. A head that does not verify stops the start here.
    let verified = applier.head()?;
    policy::check_policy_files(app_root, verified.as_ref())?;
    let logged = verified
        .as_ref()
        .and_then(|head| head.body.node_roles.clone())
        .unwrap_or_default();
    let pending = edited_files(app_root, &logged)?;
    if pending.is_empty() {
        return Ok(Vec::new());
    }
    let head = verified.as_ref().map(line::head_token).ok_or_else(|| {
        refused(EditRefusal::Invalid {
            file: pending[0].relative.display().to_string(),
            reason: "the node's authority log has no head, so no edit can name one".to_owned(),
        })
    })?;
    let keys_dir = super::envelope::authorized_keys_dir(app_root);
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .map_err(|error| anyhow!("load the node signer registry: {error}"))?;
    let mut judged = Vec::with_capacity(pending.len());
    for edit in pending {
        let file = edit.relative.display().to_string();
        if edit.line.head != head {
            return Err(refused(EditRefusal::Invalid {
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
            refused(EditRefusal::NotGranted {
                file: file.clone(),
                capability: ROLE_CHANGE_SCOPE.to_owned(),
                detail: format!("{} holds no grant on this node", edit.line.fingerprint),
            })
        })?;
        edit.line
            .verify(&edit.body, &grant.public_key)
            .map_err(|reason| refused(EditRefusal::Invalid { file, reason }))?;
        judged.push((edit, grant));
    }
    let mut accepted = Vec::with_capacity(judged.len());
    for (edit, grant) in judged {
        let file = edit.relative.display().to_string();
        let actor = ryeos_node_runtime::identity::identity_of_key(&trust, &edit.line.fingerprint)
            .map_err(|error| {
            refused(EditRefusal::NotGranted {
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
            act: {
                let mut act = serde_json::json!({
                    "role": edit.role,
                    "edit": {
                        "signer": edit.line.fingerprint,
                        "signed_at": edit.line.time,
                        "head": edit.line.head,
                        "content": edit.line.content,
                    },
                });
                if edit.line.seal {
                    act[ryeos_node_runtime::act_applier::SEAL_FIELD] =
                        serde_json::Value::Bool(true);
                }
                act
            },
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
                ActRefusal::Refused { code, detail } => refused(EditRefusal::NotGranted {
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
/// edit at its next start. With `seal`, the line asks to seal the node: the
/// edit is taken though it leaves no live grant able to change roles, where
/// the node's `authority_change` policy allows that.
pub fn sign_edit_file(
    app_root: &Path,
    file: &Path,
    key: &lillux::crypto::Ed25519SigningKey,
    signed_at: &str,
    seal: bool,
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
    let log = ryeos_node_runtime::authority_log::AuthorityLog::open_read(app_root, &node_key)?;
    let head = log.head().map(line::head_token).context(
        "the node's authority log has no head yet, so there is nothing to sign an edit against",
    )?;
    refuse_last_holder(app_root, &name, &body, seal)?;
    lillux::atomic_write(
        &target,
        line::sign_with(&body, key, &head, signed_at, seal).as_bytes(),
    )
    .map_err(|error| anyhow!("write {}: {error}", target.display()))?;
    Ok(SignedEdit {
        file: target,
        head,
        signer: lillux::signature::compute_fingerprint(&key.public_key()),
    })
}

/// Refuse, before the edit is signed, an edit of role file `name` to `body`
/// that would leave no live grant able to issue grants or change roles: the
/// node applies the edit through the same check at its next start, and a
/// refusal there stops the start. A node whose key file is absent here is
/// judged only at that start. `seal` is judged as the start will judge it.
fn refuse_last_holder(
    app_root: &Path,
    name: &std::ffi::OsStr,
    body: &str,
    seal: bool,
) -> Result<()> {
    let key_path =
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).node_signing_key_path();
    if !key_path.exists() {
        return Ok(());
    }
    let node = NodeIdentity::load(&key_path)?;
    let write = ryeos_node_runtime::act_applier::FileWrite::put(
        Path::new(NODE_ROLES_DIR).join(name),
        body.as_bytes().to_vec(),
        None,
    );
    ryeos_node_runtime::act_applier::judge_last_holder_alone(
        app_root,
        None,
        &node,
        lillux::time::unix_secs_now(),
        &[&write],
        seal,
    )
    .map(|_| ())
    .map_err(|refusal| anyhow!("{refusal}"))
}

/// The role files in the node's own space that carry an edit line, in path
/// order. Every other role file must be exactly the one the verified head
/// records: a file that differs, was added, or is missing stops the start,
/// naming each one.
fn edited_files(app_root: &Path, logged: &BTreeMap<String, String>) -> Result<Vec<Pending>> {
    let directory = app_root.join(NODE_ROLES_DIR);
    let mut names = Vec::new();
    match std::fs::read_dir(&directory) {
        Ok(read) => {
            for item in read {
                let name = item?.file_name().to_string_lossy().into_owned();
                if is_role_file_name(&name) {
                    names.push(name);
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", directory.display()));
        }
    }
    names.sort();
    let mut pending = Vec::new();
    let mut not_logged = Vec::new();
    for name in &names {
        let relative = Path::new(NODE_ROLES_DIR).join(name);
        let file = relative.display().to_string();
        let path = app_root.join(&relative);
        // What the file is (a link, not a regular file, too large) is a fact
        // about the file and refuses the start. Failing to look at it or to
        // read it is not: the same file may read fine the next time, so that
        // error stays plain and the supervisor retries it.
        let metadata = std::fs::symlink_metadata(&path)
            .with_context(|| format!("inspect {}", path.display()))?;
        let unfit = if metadata.file_type().is_symlink() {
            Some("it is a symbolic link".to_owned())
        } else if !metadata.is_file() {
            Some("it is not a regular file".to_owned())
        } else if metadata.len() > ROLE_FILE_MAX_BYTES {
            Some(format!("it is larger than {ROLE_FILE_MAX_BYTES} bytes"))
        } else {
            None
        };
        if let Some(reason) = unfit {
            return Err(refused(EditRefusal::Invalid {
                file,
                reason: format!("it cannot be read as a regular role file: {reason}"),
            }));
        }
        let bytes = lillux::read_regular_file_bounded_no_follow(&path, ROLE_FILE_MAX_BYTES)
            .with_context(|| format!("read {}", path.display()))?;
        let digest = lillux::cas::sha256_hex(&bytes);
        if logged.get(name) == Some(&digest) {
            continue;
        }
        let edit = std::str::from_utf8(&bytes)
            .ok()
            .and_then(line::split)
            .map(|(line, body)| (line, body.to_owned()));
        match edit {
            Some((line, body)) => pending.push(Pending {
                relative,
                role: name
                    .trim_end_matches(".yaml")
                    .trim_end_matches(".yml")
                    .to_owned(),
                line,
                body,
                digest,
            }),
            None => not_logged.push(file),
        }
    }
    for name in logged.keys() {
        if !names.contains(name) {
            not_logged.push(Path::new(NODE_ROLES_DIR).join(name).display().to_string());
        }
    }
    if !not_logged.is_empty() {
        not_logged.sort();
        return Err(refused(EditRefusal::NotLogged { files: not_logged }));
    }
    Ok(pending)
}

#[cfg(test)]
mod tests;
