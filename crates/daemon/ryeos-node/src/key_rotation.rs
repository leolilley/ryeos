//! Rotation of the operator key and the authoring key.
//!
//! A rotation is a signed offline operation on a stopped node. The command
//! first generates the new key into a staging path inside the key's home and
//! has the old key sign a succession statement naming it (`prepare_rotation`);
//! for the operator, the new key also signs the new genesis there, because the
//! daemon never holds an operator key. The operation then (`rotate`):
//!
//! 1. records the succession in the signer registry: the new key becomes an
//!    active signer with the old key's role and scope, the old key is retired
//!    and keeps verifying what it signed;
//! 2. for the operator only, re-issues the operator's authorized-key grant
//!    under the new key (held by the same identity, issued as the old grant
//!    was, `authorized_by` naming the rotation request), removes the old key's grant, reseals the init completion
//!    (signed by the node under the operator's rotation request, naming the
//!    new operator), and installs the genesis the command signed. That
//!    install is the commit point and the last effect of the node, so a request
//!    that stopped earlier is finished by running it again;
//! 3. for the authoring key, installs the new key at the canonical key path,
//!    which destroys the old private key. For the operator that install is the
//!    command's, in the operator's process (`install_staged_key`).
//!
//! The node key is never rotated here.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use lillux::crypto::Ed25519SigningKey;
use ryeos_engine::roots::RuntimeRoot;
use ryeos_engine::trust::{SignerRecord, SignerRole, SignerStatus, SuccessionStatement};
use ryeos_node_runtime::identity::{AuthorizedBy, GrantTerms};
use ryeos_node_runtime::state_lock::StateLock;
use serde_json::{Value, json};

use crate::trust_registry::{Actor, Change};

/// Which key a rotation replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotatedKey {
    Operator,
    Authoring,
}

impl RotatedKey {
    pub fn name(self) -> &'static str {
        match self {
            RotatedKey::Operator => "operator",
            RotatedKey::Authoring => "authoring",
        }
    }

    pub fn role(self) -> SignerRole {
        match self {
            RotatedKey::Operator => SignerRole::Operator,
            RotatedKey::Authoring => SignerRole::Authoring,
        }
    }

    /// The offline operation that applies this rotation.
    pub fn operation(self) -> &'static str {
        match self {
            RotatedKey::Operator => "node.operator.rotate",
            RotatedKey::Authoring => "node.authoring.rotate",
        }
    }

    /// The command that starts this rotation.
    pub fn command(self) -> &'static str {
        match self {
            RotatedKey::Operator => "ryeos node operator rotate",
            RotatedKey::Authoring => "ryeos node authoring rotate",
        }
    }

    fn home(self, root: &RuntimeRoot) -> PathBuf {
        match self {
            RotatedKey::Operator => root.operator_dir(),
            RotatedKey::Authoring => root.authoring_dir(),
        }
    }

    pub(crate) fn key_path(self, root: &RuntimeRoot) -> PathBuf {
        match self {
            RotatedKey::Operator => root.operator_signing_key_path(),
            RotatedKey::Authoring => root.authoring_signing_key_path(),
        }
    }

    /// Where the command stages the new key until the rotation installs it.
    pub fn staged_dir(self, root: &RuntimeRoot) -> PathBuf {
        self.home(root).join("rotation")
    }

    fn staged_key_path(self, root: &RuntimeRoot) -> PathBuf {
        self.staged_dir(root).join("next").join("private_key.pem")
    }
}

/// A refusal of a key rotation. Every one names its cure.
#[derive(Debug)]
pub enum KeyRotationError {
    NoCurrentKey {
        key: RotatedKey,
        path: PathBuf,
    },
    NotPinned {
        key: RotatedKey,
        fingerprint: String,
    },
    NotActive {
        key: RotatedKey,
        fingerprint: String,
        status: SignerStatus,
    },
    StagedKeyMissing {
        key: RotatedKey,
        path: PathBuf,
    },
    StagedKeyMismatch {
        key: RotatedKey,
        staged: String,
        statement: String,
    },
    OldKeyMismatch {
        key: RotatedKey,
        statement: String,
        current: String,
        path: PathBuf,
    },
    SignerNotOldOperator {
        signer: String,
        old: String,
    },
    /// The new grant is in place and the retiring one still is: a rotation
    /// this build did not make, which it will not finish outside the log.
    OldGrantRemains {
        old: String,
        new: String,
    },
}

impl KeyRotationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoCurrentKey { .. } => "key_rotation_no_current_key",
            Self::NotPinned { .. } => "key_rotation_not_pinned",
            Self::NotActive { .. } => "key_rotation_not_active",
            Self::StagedKeyMissing { .. } => "key_rotation_staged_key_missing",
            Self::StagedKeyMismatch { .. } => "key_rotation_staged_key_mismatch",
            Self::OldKeyMismatch { .. } => "key_rotation_old_key_mismatch",
            Self::SignerNotOldOperator { .. } => "key_rotation_signer_not_old_operator",
            Self::OldGrantRemains { .. } => "key_rotation_old_grant_remains",
        }
    }
}

impl std::fmt::Display for KeyRotationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let code = self.code();
        match self {
            Self::NoCurrentKey { key, path } => write!(
                f,
                "{code}: this node has no {} key at {}, so there is nothing to rotate. Run \
                 `ryeos init` to create it",
                key.name(),
                path.display()
            ),
            Self::NotPinned { key, fingerprint } => write!(
                f,
                "{code}: the {} key {fingerprint} has no record in the signer registry. Run \
                 `ryeos init` to pin it, then {} again",
                key.name(),
                key.command()
            ),
            Self::NotActive {
                key,
                fingerprint,
                status,
            } => write!(
                f,
                "{code}: the {} key {fingerprint} is {} in the signer registry and cannot be \
                 rotated. Inspect it with `ryeos trust show {fingerprint}`; a node whose \
                 {} key is not active needs `ryeos init` on a fresh app root",
                key.name(),
                status.as_str(),
                key.name()
            ),
            Self::StagedKeyMissing { key, path } => write!(
                f,
                "{code}: no staged new {} key at {}. The rotation operation applies a key the \
                 command stages first; run {} instead of submitting the operation by hand",
                key.name(),
                path.display(),
                key.command()
            ),
            Self::StagedKeyMismatch {
                key,
                staged,
                statement,
            } => write!(
                f,
                "{code}: the staged new {} key is {staged} but the succession statement names \
                 {statement}. Run {} again to stage a key and sign a matching statement",
                key.name(),
                key.command()
            ),
            Self::OldKeyMismatch {
                key,
                statement,
                current,
                path,
            } => write!(
                f,
                "{code}: the succession statement replaces {statement}, but the {} key at {} \
                 is {current}. Run {} again to sign a statement with the current key",
                key.name(),
                path.display(),
                key.command()
            ),
            Self::SignerNotOldOperator { signer, old } => write!(
                f,
                "{code}: an operator rotation must be signed by the key being rotated out \
                 ({old}), but the request is signed by {signer}. Run `ryeos node operator \
                 rotate` as the node's own operator"
            ),
            Self::OldGrantRemains { old, new } => write!(
                f,
                "{code}: the grants of both the new key {new} and the retiring key {old} are on \
                 this node, which a rotation of this build never leaves. Remove the grant of {old} \
                 through the node's authorization commands and run the rotation again"
            ),
        }
    }
}

impl std::error::Error for KeyRotationError {}

/// What the command hands to the rotation operation.
#[derive(Debug)]
pub struct PreparedRotation {
    /// The succession statement, signed by the old key.
    pub statement: Vec<u8>,
    /// For the operator, the new genesis signed by the new key.
    pub genesis: Option<Vec<u8>>,
    pub old_fingerprint: String,
    pub new_fingerprint: String,
}

fn require_active(
    key: RotatedKey,
    records: &[SignerRecord],
    fingerprint: &str,
) -> Result<(), KeyRotationError> {
    let Some(record) = records.iter().find(|r| r.fingerprint == fingerprint) else {
        return Err(KeyRotationError::NotPinned {
            key,
            fingerprint: fingerprint.to_owned(),
        });
    };
    if record.role != key.role() {
        return Err(KeyRotationError::NotPinned {
            key,
            fingerprint: fingerprint.to_owned(),
        });
    }
    if record.status != SignerStatus::Active {
        return Err(KeyRotationError::NotActive {
            key,
            fingerprint: fingerprint.to_owned(),
            status: record.status,
        });
    }
    Ok(())
}

fn load_current(key: RotatedKey, root: &RuntimeRoot) -> Result<Ed25519SigningKey> {
    let path = key.key_path(root);
    if lillux::read_optional_regular_file_bounded_no_follow(&path, 64 * 1024)
        .with_context(|| format!("inspect the {} key {}", key.name(), path.display()))?
        .is_none()
    {
        return Err(KeyRotationError::NoCurrentKey { key, path }.into());
    }
    lillux::crypto::load_signing_key(&path)
}

/// Generate (or reuse) the staged new key and sign the succession statement
/// with the current key. Writes only the staged key. The caller holds the
/// stopped node.
pub fn prepare_rotation(app_root: &Path, key: RotatedKey) -> Result<PreparedRotation> {
    prepare_rotation_stating(app_root, key, None)
}

/// [`prepare_rotation`] with the succession statement stating where the new
/// key is held, which a rotation of a key whose grant states a custody needs.
pub fn prepare_rotation_stating(
    app_root: &Path,
    key: RotatedKey,
    custody: Option<ryeos_engine::trust::KeyCustody>,
) -> Result<PreparedRotation> {
    let root = RuntimeRoot::new(app_root.to_path_buf());
    if key == RotatedKey::Operator
        && lillux::read_optional_regular_file_bounded_no_follow(&key.key_path(&root), 64 * 1024)?
            .is_none()
        && ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(app_root).is_ok()
    {
        anyhow::bail!(
            "operator_rotation_off_volume_key: this node's operator key is held off the node \
             (supplied at init); rotating it on one node would split an operator key that may \
             drive other nodes. A fleet key is rotated across its nodes, which is not built yet; \
             until then, answer a compromised key by re-initialising each node under a new key"
        );
    }
    let old = load_current(key, &root)?;
    let old_fingerprint = ryeos_engine::trust::compute_fingerprint(&old.public_key());
    let view = crate::trust_registry::load_view(app_root)?;
    require_active(key, &view.records, &old_fingerprint)?;
    let staged_path = key.staged_key_path(&root);
    let new = match lillux::read_optional_regular_file_bounded_no_follow(&staged_path, 64 * 1024)? {
        Some(_) => lillux::crypto::load_signing_key(&staged_path)?,
        None => lillux::crypto::create_signing_key(&staged_path)?,
    };
    let new_fingerprint = ryeos_engine::trust::compute_fingerprint(&new.public_key());
    let statement = SuccessionStatement::new(
        &old_fingerprint,
        &new.public_key(),
        &lillux::time::iso8601_now(),
    )
    .with_custody(custody)
    .render_signed(&old)
    .map_err(|reason| anyhow::anyhow!("sign the succession statement: {reason}"))?;
    let genesis = match key {
        RotatedKey::Operator => Some(crate::init::build_rotated_operator_genesis(
            app_root,
            &new,
            &old_fingerprint,
        )?),
        RotatedKey::Authoring => None,
    };
    Ok(PreparedRotation {
        statement: statement.into_bytes(),
        genesis,
        old_fingerprint,
        new_fingerprint,
    })
}

/// What a rotation is applied with.
pub struct RotationRequest<'a> {
    pub app_root: &'a Path,
    pub state_lock: &'a StateLock,
    pub node_key: &'a Ed25519SigningKey,
    pub request_digest: &'a str,
    /// Fingerprint of the key that signed the offline request.
    pub signer_fingerprint: &'a str,
    /// Signs the init completion the operator rotation reseals: the node key
    /// under the rotation request.
    pub signer: crate::apply_authority::DocumentSigner<'a>,
    pub statement: &'a str,
    /// The new operator's genesis, signed by the new key. Required for an
    /// operator rotation, absent for an authoring rotation.
    pub genesis: Option<&'a [u8]>,
}

/// Apply a rotation. Every step converges, so running a request again after
/// any interruption finishes it.
pub fn rotate(key: RotatedKey, request: RotationRequest<'_>) -> Result<Value> {
    let RotationRequest {
        app_root,
        state_lock,
        node_key,
        request_digest,
        signer_fingerprint,
        signer,
        statement,
        genesis,
    } = request;
    let root = RuntimeRoot::new(app_root.to_path_buf());
    // The operator's key is not on the node: who the operator is comes from
    // the public genesis. The authoring key is the daemon's own.
    let current_fingerprint = match key {
        RotatedKey::Operator => {
            ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(app_root)?
                .fingerprint()
                .to_owned()
        }
        RotatedKey::Authoring => {
            let current = load_current(key, &root)?;
            ryeos_engine::trust::compute_fingerprint(&current.public_key())
        }
    };
    let named = SuccessionStatement::parse_unverified(statement)
        .map_err(|reason| crate::trust_registry::TrustChangeError::SuccessionInvalid { reason })?;
    let key_path = key.key_path(&root);

    if current_fingerprint == named.new_fingerprint {
        // The new key is already in force: the commit point passed.
        return Ok(json!({
            "key": key.name(),
            "old_fingerprint": named.old_fingerprint,
            "new_fingerprint": named.new_fingerprint,
            "already_rotated": true,
        }));
    }
    if current_fingerprint != named.old_fingerprint {
        return Err(KeyRotationError::OldKeyMismatch {
            key,
            statement: named.old_fingerprint,
            current: current_fingerprint,
            path: key_path,
        }
        .into());
    }
    let view = crate::trust_registry::load_view(app_root)?;
    require_active_or_succeeded(key, &view.records, &named)?;
    if key == RotatedKey::Operator && signer_fingerprint != named.old_fingerprint {
        return Err(KeyRotationError::SignerNotOldOperator {
            signer: signer_fingerprint.to_owned(),
            old: named.old_fingerprint,
        }
        .into());
    }
    let new_public = decode_public_key(&named.new_public_key)?;
    // The authoring key is installed by the operation that rotates it; its
    // staged copy must be here. The operator's new key stays with the
    // operator: the node holds only its public half.
    match key {
        RotatedKey::Authoring => {
            let staged_path = key.staged_key_path(&root);
            if lillux::read_optional_regular_file_bounded_no_follow(&staged_path, 64 * 1024)?
                .is_none()
            {
                return Err(KeyRotationError::StagedKeyMissing {
                    key,
                    path: staged_path,
                }
                .into());
            }
            let staged = lillux::crypto::load_signing_key(&staged_path)?;
            let staged_fingerprint = ryeos_engine::trust::compute_fingerprint(&staged.public_key());
            if staged_fingerprint != named.new_fingerprint {
                return Err(KeyRotationError::StagedKeyMismatch {
                    key,
                    staged: staged_fingerprint,
                    statement: named.new_fingerprint,
                }
                .into());
            }
        }
        RotatedKey::Operator => {}
    }
    let operator_genesis = match key {
        RotatedKey::Operator => Some(genesis.context(
            "an operator rotation carries the new genesis, signed by the new key: run `ryeos \
             node operator rotate` instead of submitting the operation by hand",
        )?),
        RotatedKey::Authoring => None,
    };

    // 1. The succession, recorded in the registry.
    let outcome = crate::trust_registry::apply_change(
        app_root,
        state_lock,
        &Actor {
            node_key,
            operator: signer_fingerprint,
            request_digest,
        },
        &Change::Succeed {
            old_fingerprint: named.old_fingerprint.clone(),
            statement: statement.to_owned(),
        },
    )?;

    let mut result = json!({
        "key": key.name(),
        "old_fingerprint": named.old_fingerprint,
        "new_fingerprint": named.new_fingerprint,
        "already_rotated": false,
        "records": outcome.records,
        "events_written": outcome.events_written,
        "registry_digest": outcome.registry_digest,
    });

    // 2. What the operator key carries beyond the registry record.
    if let Some(operator_genesis) = operator_genesis {
        // Read before the old grant goes: a read of the completion in force
        // verifies the grant that signed it. A rerun after the grant moved
        // reads it by this request's own rotation entry.
        let carried = crate::init::RotationSeal::carried(app_root, request_digest)?;
        let grants = reissue_operator_grant(
            app_root,
            state_lock,
            node_key,
            &new_public,
            &named.old_fingerprint,
            request_digest,
            named.custody,
        )?;
        // The completion records where the log holds this rotation, so boot
        // reads nothing the log's retention could drop.
        let record = crate::init::root_judgement::rotation_record(
            app_root,
            &node_key.public_key(),
            request_digest,
        )?;
        crate::init::seal_rotation_completion(
            app_root,
            signer,
            &named.new_fingerprint,
            crate::init::RotationSeal::new(carried, record),
        )
        .context("reseal the init completion naming the new operator")?;
        // The genesis names the operator the node now serves; installing it
        // is the commit point and the node's last effect.
        crate::init::install_rotated_operator_genesis(
            app_root,
            operator_genesis,
            &new_public,
            &named.old_fingerprint,
        )?;
        result["operator_grant"] = grants;
        result["genesis"] = json!({
            "operator_fingerprint": named.new_fingerprint,
            "predecessor_fingerprint": named.old_fingerprint,
        });
    }

    // 3. The authoring key is installed here; the atomic replace destroys the
    // old private key, and the staged copy goes after it.
    if key == RotatedKey::Authoring {
        install_staged_key(app_root, key)?;
        result["installed_at"] = json!(key_path);
    }
    Ok(result)
}

fn decode_public_key(encoded: &str) -> Result<lillux::crypto::PublicKey> {
    lillux::crypto::PublicKey::parse_ed25519(encoded)
        .context("the succession statement's new key is not `ed25519:<base64>` of an Ed25519 key")
}

/// Install the staged new key at the key's canonical path, which destroys the
/// old private key, and remove the staging directory. The operator's command
/// does this in its own process once the node has applied the rotation.
pub fn install_staged_key(app_root: &Path, key: RotatedKey) -> Result<PathBuf> {
    let root = RuntimeRoot::new(app_root.to_path_buf());
    let key_path = key.key_path(&root);
    let staged_path = key.staged_key_path(&root);
    let pem = lillux::read_regular_file_bounded_no_follow(&staged_path, 64 * 1024)
        .with_context(|| format!("read the staged key {}", staged_path.display()))?;
    lillux::atomic_write_private(&key_path, &pem)
        .map_err(|error| anyhow::anyhow!("install the new key {}: {error}", key_path.display()))?;
    lillux::remove_dir_all_durable(&key.staged_dir(&root))
        .context("remove the staged key after installing it")?;
    Ok(key_path)
}

/// Whether a staged operator key is the operator the node now records, which
/// means the rotation was applied and only the key install is left. The
/// operator's command finishes it with [`install_staged_key`]; a rerun after
/// an interruption lands here.
pub fn staged_key_is_the_applied_operator(app_root: &Path) -> Result<bool> {
    let root = RuntimeRoot::new(app_root.to_path_buf());
    let staged_path = RotatedKey::Operator.staged_key_path(&root);
    if lillux::read_optional_regular_file_bounded_no_follow(&staged_path, 64 * 1024)?.is_none() {
        return Ok(false);
    }
    let staged = lillux::crypto::load_signing_key(&staged_path)?;
    let operator = ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(app_root)?;
    Ok(operator.fingerprint() == ryeos_engine::trust::compute_fingerprint(&staged.public_key()))
}

/// The old key is `active` before the succession and `retired` after it, so a
/// rerun over a recorded succession passes. A revoked or foreign-role key is
/// refused.
fn require_active_or_succeeded(
    key: RotatedKey,
    records: &[SignerRecord],
    named: &SuccessionStatement,
) -> Result<(), KeyRotationError> {
    let Some(old) = records
        .iter()
        .find(|r| r.fingerprint == named.old_fingerprint)
    else {
        return Err(KeyRotationError::NotPinned {
            key,
            fingerprint: named.old_fingerprint.clone(),
        });
    };
    if old.role != key.role() {
        return Err(KeyRotationError::NotPinned {
            key,
            fingerprint: named.old_fingerprint.clone(),
        });
    }
    let recorded = records
        .iter()
        .any(|r| r.fingerprint == named.new_fingerprint && r.status == SignerStatus::Active);
    if old.status == SignerStatus::Active || (old.status == SignerStatus::Retired && recorded) {
        return Ok(());
    }
    Err(KeyRotationError::NotActive {
        key,
        fingerprint: named.old_fingerprint.clone(),
        status: old.status,
    })
}

/// Issue the new operator's grant, held by the same identity and issued as
/// the old key's grant was (`authorized_by` naming the request that asked for
/// the rotation), and remove the old key's.
pub(crate) fn reissue_operator_grant(
    app_root: &Path,
    held: &dyn ryeos_node_runtime::state_lock::HeldStateLock,
    node_key: &Ed25519SigningKey,
    new_operator: &lillux::crypto::PublicKey,
    old_fingerprint: &str,
    request_digest: &str,
    stated_custody: Option<ryeos_engine::trust::KeyCustody>,
) -> Result<Value> {
    let directory = crate::offline_operation::authorized_keys_dir(app_root);
    let new_fingerprint = ryeos_engine::trust::compute_fingerprint(new_operator);
    let node = ryeos_node_runtime::identity::NodeIdentity::from_signing_key(node_key.clone())?;
    // An act carries the window the log's head states; a node whose log has
    // no head yet takes the policy's, and refuses typed without it.
    let (retention, policy_error) =
        match ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy::load_offline(
            app_root, &node,
        ) {
            Ok(policy) => (Some(policy.retention()), None),
            Err(error) => (None, Some(error)),
        };
    let applier = ryeos_node_runtime::act_applier::Applier {
        authorized_keys_dir: None,
        app_root,
        held,
        node_key,
        retention: retention.as_ref(),
        now: lillux::time::unix_secs_now(),
    };
    // A run a crash stopped after its entry was logged is finished before
    // either grant file is read: the old file may be gone and the new one
    // still staged.
    applier.settle()?;
    let new_grant_path = directory.join(format!("{new_fingerprint}.toml"));
    let old_grant_path = directory.join(format!("{old_fingerprint}.toml"));
    let new_in_place =
        lillux::read_optional_regular_file_bounded_no_follow(&new_grant_path, 1024 * 1024)?
            .is_some();
    if new_in_place {
        let old_remains =
            lillux::read_optional_regular_file_bounded_no_follow(&old_grant_path, 1024 * 1024)?
                .is_some();
        if old_remains {
            return Err(KeyRotationError::OldGrantRemains {
                old: old_fingerprint.to_owned(),
                new: new_fingerprint,
            }
            .into());
        }
    } else {
        let old = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
            old_fingerprint,
            &directory,
            &node,
        )?
        .ok_or_else(|| {
            anyhow::anyhow!("the retiring operator key {old_fingerprint} holds no grant")
        })?;
        let issuance = rotated_issuance(
            app_root,
            node_key,
            &old.issued,
            &new_fingerprint,
            stated_custody,
        )?;
        let terms = GrantTerms {
            expires_at: old.expires_at,
            authorized_by: AuthorizedBy::principal_request(
                old_fingerprint,
                Some(request_digest.to_owned()),
            ),
            issued: issuance,
        };
        // The grant moves to the new key as one logged act, so the log holds
        // the new grant's digest and a signed request can name its position.
        applier
            .rotate_grant(
                &directory,
                &ryeos_node_runtime::act_applier::GrantRotation {
                    old: &old,
                    new_public_key: new_operator,
                    new_fingerprint: &new_fingerprint,
                    content: &old.content,
                    terms: &terms,
                    request_digest,
                },
            )
            .map_err(|refusal| match policy_error {
                Some(cause) => anyhow::anyhow!(
                    "{refusal}; the node's authority log policy did not load: {cause:#}"
                ),
                None => anyhow::anyhow!("{refusal}"),
            })?;
    }
    Ok(json!({
        "issued": new_fingerprint,
        "removed": old_fingerprint,
        "expires_at": "none",
        "authorized_by": {
            "principal": format!("fp:{old_fingerprint}"),
            "request_digest": request_digest,
        },
    }))
}

/// The retiring grant's issuance for the new key: the same issuance, with
/// the custody it states for the old key replaced by the new key's own, as
/// the node finds it or the key's pinned record states it. The old key's
/// custody is never carried over to another key.
fn rotated_issuance(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
    old: &ryeos_node_runtime::identity::Issuance,
    new_fingerprint: &str,
    stated: Option<ryeos_engine::trust::KeyCustody>,
) -> Result<ryeos_node_runtime::identity::Issuance> {
    use ryeos_node_runtime::condition::{CustodyRefusal, judge_stated_custody};
    let mut issued = old.clone();
    if old.custody.is_some() {
        let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
            .context("load the node's trust to find the new operator key's custody")?;
        let node_fingerprint = ryeos_engine::trust::compute_fingerprint(&node_key.public_key());
        // The one rule a grant moving to a new key follows, live pass-on's.
        let custody = judge_stated_custody(
            app_root,
            &node_fingerprint,
            &trust,
            new_fingerprint,
            stated,
        )
        .map_err(|refusal| match refusal {
            CustodyRefusal::Unknown => anyhow::anyhow!(
                "rotation_custody_unknown_value: the custody stated for the new key \
                 {new_fingerprint} is not one this node knows"
            ),
            CustodyRefusal::RecordsDisagree => anyhow::anyhow!(
                "rotation_custody_conflict: the node's own records for the new key \
                 {new_fingerprint} disagree about where it is held"
            ),
            CustodyRefusal::Conflict { known, proof } => anyhow::anyhow!(
                "rotation_custody_conflict: the new key {new_fingerprint} is stated as \
                     {stated:?} but is already {known:?} ({})",
                proof.label()
            ),
        })?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "rotation_custody_unknown: the retiring grant states where its key is held, \
                     and where the new key {new_fingerprint} is held is neither found by the \
                     node, nor stated by a pinned record, nor stated in the succession \
                     statement (`--custody`)"
            )
        })?;
        issued.custody = Some(custody);
    }
    Ok(issued)
}

/// How long one key has been in service, as the doctor reports it. Age is a
/// report: no threshold turns it into a refusal.
#[derive(Debug, Clone, serde::Serialize)]
pub struct KeyAge {
    /// `node`, `operator`, `authoring`, `publisher` or `project_author`.
    pub role: String,
    pub label: String,
    pub fingerprint: String,
    /// `active`, `retired` or `revoked`; `implicit` for the node key.
    pub status: String,
    /// When the key entered service, as written in the record it comes from.
    pub since: Option<String>,
    pub age_days: Option<u64>,
    /// Where `since` was read: `operator_genesis`, `registry_event` or
    /// `node_identity`.
    pub source: &'static str,
}

fn age_days(since: &str, now_unix: u64) -> Option<u64> {
    let then = lillux::time::unix_secs_from_iso8601(since)?;
    Some(now_unix.saturating_sub(then) / 86_400)
}

/// The age of the node key and of every operator, authoring and publisher key
/// in the signer registry. The operator's age comes from its genesis when the
/// genesis names it, every other key's from the signing time of the registry
/// event that pinned it, and the node key's from its public identity.
pub fn key_ages(app_root: &Path, now_unix: u64) -> Result<Vec<KeyAge>> {
    use ryeos_engine::trust::{
        events_dir, key_pinned_at, load_event_chain_timed, load_node_verifying_key,
        load_signer_records, signers_dir,
    };
    let node_key = load_node_verifying_key(app_root)?;
    let records = load_signer_records(&signers_dir(app_root), &node_key)?;
    let chain = load_event_chain_timed(&events_dir(app_root), &node_key)?;
    let root = RuntimeRoot::new(app_root.to_path_buf());
    let mut ages = Vec::new();

    let node_identity = ryeos_node_runtime::identity::NodeIdentity::load_public_identity(
        &ryeos_engine::trust::node_public_identity_path(app_root),
    )
    .ok();
    ages.push(KeyAge {
        role: "node".to_owned(),
        label: "node".to_owned(),
        fingerprint: ryeos_engine::trust::compute_fingerprint(&node_key),
        status: "implicit".to_owned(),
        age_days: node_identity
            .as_ref()
            .and_then(|doc| age_days(&doc.created_at, now_unix)),
        since: node_identity.map(|doc| doc.created_at),
        source: "node_identity",
    });

    let genesis = lillux::read_optional_regular_file_bounded_no_follow(
        &root.operator_genesis_path(),
        64 * 1024,
    )?
    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    let genesis_created = |fingerprint: &str| -> Option<String> {
        let genesis = genesis.as_ref()?;
        if genesis.get("operator_fingerprint")?.as_str()? != fingerprint {
            return None;
        }
        genesis.get("created_at")?.as_str().map(str::to_owned)
    };

    let mut keyed = records
        .iter()
        .filter(|record| {
            matches!(
                record.role,
                SignerRole::Operator | SignerRole::Authoring | SignerRole::Publisher
            )
        })
        .collect::<Vec<_>>();
    keyed.sort_by(|a, b| {
        (a.role.as_str(), &a.label, &a.fingerprint).cmp(&(
            b.role.as_str(),
            &b.label,
            &b.fingerprint,
        ))
    });
    for record in keyed {
        let from_genesis = if record.role == SignerRole::Operator {
            genesis_created(&record.fingerprint)
        } else {
            None
        };
        let (since, source) = match from_genesis {
            Some(created) => (Some(created), "operator_genesis"),
            None => (key_pinned_at(&chain, &record.fingerprint), "registry_event"),
        };
        ages.push(KeyAge {
            role: record.role.as_str().to_owned(),
            label: record.label.clone(),
            fingerprint: record.fingerprint.clone(),
            status: record.status.as_str().to_owned(),
            age_days: since.as_deref().and_then(|s| age_days(s, now_unix)),
            since,
            source,
        });
    }
    Ok(ages)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_registry::{Actor, Change, apply_change, load_view};
    use ryeos_engine::trust::{SignerScope, TrustStore};
    use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};

    struct Node {
        root: tempfile::TempDir,
        key: Ed25519SigningKey,
    }

    impl Node {
        fn new() -> Self {
            use base64::Engine as _;
            let root = tempfile::tempdir().unwrap();
            let dir = root.path().join(".ryeos/node/identity");
            std::fs::create_dir_all(&dir).unwrap();
            let key = lillux::crypto::create_signing_key(&dir.join("private_key.pem")).unwrap();
            let vk = key.public_key();
            let doc = json!({
                "kind": "identity/v1",
                "principal_id": format!("fp:{}", ryeos_engine::trust::compute_fingerprint(&vk)),
                "signing_key": format!(
                    "ed25519:{}",
                    base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes())
                ),
            });
            std::fs::write(dir.join("public-identity.json"), doc.to_string()).unwrap();
            Self { root, key }
        }

        /// Start the node's authority log, so an act on it has a head to take
        /// its window from, as a node set up by `ryeos init` has.
        fn start_log(&self) {
            let lock = StateLock::acquire(&default_lock_path(self.path())).unwrap();
            let retention = ryeos_node_runtime::authority_log::trim::Retention {
                body_retention_secs: 1_000,
                envelope_retention_secs: 1_000,
                max_bytes: 1 << 30,
            };
            let genesis = ryeos_node_runtime::authority_log::Body {
                actor: ryeos_node_runtime::grant_body::test_identity(),
                subject: None,
                act: json!({"issue": "genesis"}),
                before: None,
                after: Some("0".repeat(64)),
            };
            ryeos_node_runtime::act_applier::Applier {
                authorized_keys_dir: None,
                app_root: self.path(),
                held: &lock,
                node_key: &self.key,
                retention: Some(&retention),
                now: 10,
            }
            .genesis(vec![genesis])
            .unwrap();
        }

        fn path(&self) -> &Path {
            self.root.path()
        }

        /// Create the key of `key` at its canonical path and pin it.
        fn with_key(&self, key: RotatedKey, scope: SignerScope) -> String {
            let root = RuntimeRoot::new(self.path().to_path_buf());
            let created = lillux::crypto::create_signing_key(&key.key_path(&root)).unwrap();
            let lock = StateLock::acquire(&default_lock_path(self.path())).unwrap();
            apply_change(
                self.path(),
                &lock,
                &Actor {
                    node_key: &self.key,
                    operator: "op",
                    request_digest: &format!("pin-{}", key.name()),
                },
                &Change::Pin {
                    key: created.public_key(),
                    label: key.name().to_owned(),
                    role: key.role(),
                    scope,
                },
            )
            .unwrap();
            ryeos_engine::trust::compute_fingerprint(&created.public_key())
        }

        fn rotate(
            &self,
            key: RotatedKey,
            request: &str,
            signer: &str,
            statement: &str,
        ) -> Result<Value> {
            self.rotate_with(key, request, signer, statement, None)
        }

        fn rotate_with(
            &self,
            key: RotatedKey,
            request: &str,
            signer: &str,
            statement: &str,
            genesis: Option<&[u8]>,
        ) -> Result<Value> {
            self.start_log();
            let lock = StateLock::acquire(&default_lock_path(self.path())).unwrap();
            rotate(
                key,
                RotationRequest {
                    app_root: self.path(),
                    state_lock: &lock,
                    node_key: &self.key,
                    request_digest: request,
                    signer_fingerprint: signer,
                    signer: crate::apply_authority::DocumentSigner::Node(&self.key),
                    statement,
                    genesis,
                },
            )
        }

        /// Create the operator key at its canonical path with the public
        /// records the node reads: the genesis and the registry record.
        fn with_operator(&self) -> String {
            let root = RuntimeRoot::new(self.path().to_path_buf());
            let created =
                lillux::crypto::create_signing_key(&RotatedKey::Operator.key_path(&root)).unwrap();
            ryeos_node_runtime::operator_identity::test_support::write_operator_records_for_key(
                self.path(),
                &self.key,
                &created,
            );
            ryeos_engine::trust::compute_fingerprint(&created.public_key())
        }

        fn installed(&self, key: RotatedKey) -> String {
            let root = RuntimeRoot::new(self.path().to_path_buf());
            let loaded = lillux::crypto::load_signing_key(&key.key_path(&root)).unwrap();
            ryeos_engine::trust::compute_fingerprint(&loaded.public_key())
        }
    }

    fn error_code(error: &anyhow::Error) -> &'static str {
        error
            .downcast_ref::<KeyRotationError>()
            .map(KeyRotationError::code)
            .unwrap_or("not_a_key_rotation_error")
    }

    #[test]
    fn prepare_stages_a_key_and_signs_the_succession_with_the_old_key() {
        let node = Node::new();
        let old_fp = node.with_key(RotatedKey::Authoring, SignerScope::authoring_default());
        let prepared = prepare_rotation(node.path(), RotatedKey::Authoring).unwrap();
        assert_eq!(prepared.old_fingerprint, old_fp);
        assert_ne!(prepared.new_fingerprint, old_fp);
        let view = load_view(node.path()).unwrap();
        let old = view
            .records
            .iter()
            .find(|r| r.fingerprint == old_fp)
            .unwrap();
        let statement = SuccessionStatement::parse_and_verify(
            std::str::from_utf8(&prepared.statement).unwrap(),
            old,
        )
        .unwrap();
        assert_eq!(statement.new_fingerprint, prepared.new_fingerprint);
        // Nothing is installed yet and a second prepare reuses the staged key.
        assert_eq!(node.installed(RotatedKey::Authoring), old_fp);
        let again = prepare_rotation(node.path(), RotatedKey::Authoring).unwrap();
        assert_eq!(again.new_fingerprint, prepared.new_fingerprint);
    }

    #[test]
    fn authoring_rotation_retires_the_old_key_and_the_new_one_keeps_its_scope() {
        let node = Node::new();
        let old_fp = node.with_key(RotatedKey::Authoring, SignerScope::authoring_default());
        let prepared = prepare_rotation(node.path(), RotatedKey::Authoring).unwrap();
        let statement = String::from_utf8(prepared.statement).unwrap();
        let result = node
            .rotate(RotatedKey::Authoring, "req-1", &"d".repeat(64), &statement)
            .unwrap();
        assert_eq!(result["already_rotated"], false);
        assert_eq!(
            node.installed(RotatedKey::Authoring),
            prepared.new_fingerprint
        );
        let root = RuntimeRoot::new(node.path().to_path_buf());
        assert!(!RotatedKey::Authoring.staged_dir(&root).exists());

        let store = TrustStore::load_node_registry(node.path()).unwrap();
        let old = store.signer(&old_fp).unwrap();
        let new = store.signer(&prepared.new_fingerprint).unwrap();
        assert_eq!(old.status, SignerStatus::Retired);
        assert_eq!(new.status, SignerStatus::Active);
        assert_eq!(new.role, SignerRole::Authoring);
        assert_eq!(new.scope, SignerScope::authoring_default());
        assert!(
            store.is_trusted(&old_fp),
            "items the retired key signed still verify"
        );
    }

    #[test]
    fn rerunning_a_finished_rotation_changes_nothing() {
        let node = Node::new();
        node.with_key(RotatedKey::Authoring, SignerScope::authoring_default());
        let prepared = prepare_rotation(node.path(), RotatedKey::Authoring).unwrap();
        let statement = String::from_utf8(prepared.statement).unwrap();
        node.rotate(RotatedKey::Authoring, "req-1", &"d".repeat(64), &statement)
            .unwrap();
        let digest = load_view(node.path()).unwrap().registry_digest;
        let again = node
            .rotate(RotatedKey::Authoring, "req-1", &"d".repeat(64), &statement)
            .unwrap();
        assert_eq!(again["already_rotated"], true);
        assert_eq!(load_view(node.path()).unwrap().registry_digest, digest);
    }

    #[test]
    fn a_rotation_that_stopped_before_installing_the_key_is_finished_by_a_rerun() {
        let node = Node::new();
        let old_fp = node.with_key(RotatedKey::Authoring, SignerScope::authoring_default());
        let prepared = prepare_rotation(node.path(), RotatedKey::Authoring).unwrap();
        let statement = String::from_utf8(prepared.statement).unwrap();
        // The succession was recorded, then the process stopped.
        let lock = StateLock::acquire(&default_lock_path(node.path())).unwrap();
        apply_change(
            node.path(),
            &lock,
            &Actor {
                node_key: &node.key,
                operator: "op",
                request_digest: "req-1",
            },
            &Change::Succeed {
                old_fingerprint: old_fp.clone(),
                statement: statement.clone(),
            },
        )
        .unwrap();
        drop(lock);
        assert_eq!(node.installed(RotatedKey::Authoring), old_fp);
        node.rotate(RotatedKey::Authoring, "req-1", &"d".repeat(64), &statement)
            .unwrap();
        assert_eq!(
            node.installed(RotatedKey::Authoring),
            prepared.new_fingerprint
        );
    }

    #[test]
    fn rotation_without_a_staged_key_names_the_command() {
        let node = Node::new();
        node.with_key(RotatedKey::Authoring, SignerScope::authoring_default());
        let prepared = prepare_rotation(node.path(), RotatedKey::Authoring).unwrap();
        let statement = String::from_utf8(prepared.statement).unwrap();
        let root = RuntimeRoot::new(node.path().to_path_buf());
        std::fs::remove_dir_all(RotatedKey::Authoring.staged_dir(&root)).unwrap();
        let error = node
            .rotate(RotatedKey::Authoring, "req-1", &"d".repeat(64), &statement)
            .unwrap_err();
        assert_eq!(error_code(&error), "key_rotation_staged_key_missing");
        assert!(error.to_string().contains("ryeos node authoring rotate"));
    }

    #[test]
    fn a_statement_for_another_key_is_refused() {
        let node = Node::new();
        let current = node.with_key(RotatedKey::Authoring, SignerScope::authoring_default());
        prepare_rotation(node.path(), RotatedKey::Authoring).unwrap();
        let other = Ed25519SigningKey::from_seed(&[7u8; 32]);
        let other_fp = ryeos_engine::trust::compute_fingerprint(&other.public_key());
        let statement = SuccessionStatement::new(
            &other_fp,
            &Ed25519SigningKey::from_seed(&[8u8; 32]).public_key(),
            "2026-01-01T00:00:00Z",
        )
        .render_signed(&other)
        .unwrap();
        let error = node
            .rotate(RotatedKey::Authoring, "req-1", &"d".repeat(64), &statement)
            .unwrap_err();
        assert_eq!(error_code(&error), "key_rotation_old_key_mismatch");
        assert!(error.to_string().contains(&current));
        assert_eq!(node.installed(RotatedKey::Authoring), current);
    }

    #[test]
    fn a_staged_key_the_statement_does_not_name_is_refused() {
        let node = Node::new();
        let current = node.with_key(RotatedKey::Authoring, SignerScope::authoring_default());
        prepare_rotation(node.path(), RotatedKey::Authoring).unwrap();
        let old = lillux::crypto::load_signing_key(
            &RotatedKey::Authoring.key_path(&RuntimeRoot::new(node.path().to_path_buf())),
        )
        .unwrap();
        let statement = SuccessionStatement::new(
            &current,
            &Ed25519SigningKey::from_seed(&[8u8; 32]).public_key(),
            "2026-01-01T00:00:00Z",
        )
        .render_signed(&old)
        .unwrap();
        let error = node
            .rotate(RotatedKey::Authoring, "req-1", &"d".repeat(64), &statement)
            .unwrap_err();
        assert_eq!(error_code(&error), "key_rotation_staged_key_mismatch");
        assert_eq!(node.installed(RotatedKey::Authoring), current);
    }

    #[test]
    fn operator_rotate_requires_old_key_signature() {
        let node = Node::new();
        let old_fp = node.with_operator();
        let prepared = prepare_rotation(node.path(), RotatedKey::Operator).unwrap();
        let statement = String::from_utf8(prepared.statement).unwrap();
        let before = load_view(node.path()).unwrap().registry_digest;
        let error = node
            .rotate_with(
                RotatedKey::Operator,
                "req-1",
                &"e".repeat(64),
                &statement,
                prepared.genesis.as_deref(),
            )
            .unwrap_err();
        assert_eq!(error_code(&error), "key_rotation_signer_not_old_operator");
        assert!(error.to_string().contains(&old_fp));
        assert_eq!(load_view(node.path()).unwrap().registry_digest, before);
        assert_eq!(node.installed(RotatedKey::Operator), old_fp);
    }

    #[test]
    fn rotating_a_key_with_no_record_names_init() {
        let node = Node::new();
        let root = RuntimeRoot::new(node.path().to_path_buf());
        lillux::crypto::create_signing_key(&RotatedKey::Authoring.key_path(&root)).unwrap();
        let error = prepare_rotation(node.path(), RotatedKey::Authoring).unwrap_err();
        assert_eq!(error_code(&error), "key_rotation_not_pinned");
        assert!(error.to_string().contains("ryeos init"));
    }

    #[test]
    fn rotating_a_node_with_no_key_names_init() {
        let node = Node::new();
        let error = prepare_rotation(node.path(), RotatedKey::Operator).unwrap_err();
        assert_eq!(error_code(&error), "key_rotation_no_current_key");
        assert!(error.to_string().contains("ryeos init"));
    }

    #[test]
    fn a_retired_key_cannot_be_rotated_again() {
        let node = Node::new();
        let old_fp = node.with_key(RotatedKey::Authoring, SignerScope::authoring_default());
        let lock = StateLock::acquire(&default_lock_path(node.path())).unwrap();
        apply_change(
            node.path(),
            &lock,
            &Actor {
                node_key: &node.key,
                operator: "op",
                request_digest: "retire",
            },
            &Change::Retire {
                fingerprint: old_fp.clone(),
            },
        )
        .unwrap();
        drop(lock);
        let error = prepare_rotation(node.path(), RotatedKey::Authoring).unwrap_err();
        assert_eq!(error_code(&error), "key_rotation_not_active");
        assert!(error.to_string().contains("ryeos trust show"));
    }

    #[test]
    fn the_reissued_operator_grant_keeps_its_holder_and_issue_and_names_the_request() {
        let node = Node::new();
        let identity = ryeos_node_runtime::identity::NodeIdentity::load(
            &RuntimeRoot::new(node.path().to_path_buf()).node_signing_key_path(),
        )
        .unwrap();
        let old = Ed25519SigningKey::from_seed(&[3u8; 32]);
        let new = Ed25519SigningKey::from_seed(&[4u8; 32]);
        let old_fp = ryeos_engine::trust::compute_fingerprint(&old.public_key());
        let new_fp = ryeos_engine::trust::compute_fingerprint(&new.public_key());
        let directory = crate::offline_operation::authorized_keys_dir(node.path());
        std::fs::create_dir_all(&directory).unwrap();
        let first_grant = ryeos_node_runtime::identity::GrantTerms {
            expires_at: ryeos_node_runtime::identity::GrantExpiry::None,
            authorized_by: AuthorizedBy::principal_request(&old_fp, None),
            issued: ryeos_node_runtime::identity::Issuance::genesis(
                ryeos_node_runtime::grant_body::test_identity(),
            ),
        };
        let content =
            ryeos_node_runtime::identity::GrantContent::for_tests("operator", &["*".to_owned()]);
        ryeos_node_runtime::identity::write_authorized_key_toml(
            &directory,
            &old_fp,
            &base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                old.public_key().raw_bytes(),
            ),
            &content,
            "2026-01-01T00:00:00Z",
            &first_grant,
            &node.key,
            ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
        )
        .unwrap();

        let request = "f".repeat(64);
        node.start_log();
        let lock = StateLock::acquire(&default_lock_path(node.path())).unwrap();
        let report = reissue_operator_grant(
            node.path(),
            &lock,
            &node.key,
            &new.public_key(),
            &old_fp,
            &request,
            None,
        )
        .unwrap();
        assert_eq!(report["issued"], new_fp);
        assert_eq!(report["removed"], old_fp);
        assert!(!directory.join(format!("{old_fp}.toml")).exists());
        let text = std::fs::read_to_string(directory.join(format!("{new_fp}.toml"))).unwrap();
        assert!(text.contains("schema_version = 4"), "{text}");
        let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
            &new_fp, &directory, &identity,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            grant.expires_at,
            ryeos_node_runtime::identity::GrantExpiry::None
        );
        assert_eq!(grant.authorized_by.principal, format!("fp:{old_fp}"));
        assert_eq!(grant.content, content);
        assert_eq!(grant.issued, first_grant.issued);
        assert_eq!(
            grant.authorized_by.request_digest.as_deref(),
            Some(request.as_str())
        );
        // Issuing again keeps the grant.
        reissue_operator_grant(
            node.path(),
            &lock,
            &node.key,
            &new.public_key(),
            &old_fp,
            &request,
            None,
        )
        .unwrap();
        let log = ryeos_node_runtime::authority_log::AuthorityLog::open_read(
            node.path(),
            &node.key.public_key(),
        )
        .unwrap();
        let digest = lillux::cas::sha256_hex(
            &std::fs::read(directory.join(format!("{new_fp}.toml"))).unwrap(),
        );
        assert!(
            log.grant_position(&digest).unwrap().is_some(),
            "the log holds the new grant's digest"
        );
    }

    /// A node with the operator's grant for `seed` on disk and its log started.
    fn node_with_operator_grant(seed: u8) -> (Node, Ed25519SigningKey, String) {
        let node = Node::new();
        let old = Ed25519SigningKey::from_seed(&[seed; 32]);
        let old_fp = ryeos_engine::trust::compute_fingerprint(&old.public_key());
        let directory = crate::offline_operation::authorized_keys_dir(node.path());
        std::fs::create_dir_all(&directory).unwrap();
        let terms = ryeos_node_runtime::identity::GrantTerms {
            expires_at: ryeos_node_runtime::identity::GrantExpiry::None,
            authorized_by: AuthorizedBy::principal_request(&old_fp, None),
            issued: ryeos_node_runtime::identity::Issuance::genesis(
                ryeos_node_runtime::grant_body::test_identity(),
            ),
        };
        ryeos_node_runtime::identity::write_authorized_key_toml(
            &directory,
            &old_fp,
            &base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                old.public_key().raw_bytes(),
            ),
            &ryeos_node_runtime::identity::GrantContent::for_tests("operator", &["*".to_owned()]),
            "2026-01-01T00:00:00Z",
            &terms,
            &node.key,
            ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
        )
        .unwrap();
        node.start_log();
        (node, old, old_fp)
    }

    #[test]
    fn both_grants_present_is_refused_typed_and_the_old_one_is_not_removed_outside_the_log() {
        let (node, _old, old_fp) = node_with_operator_grant(3);
        let new = Ed25519SigningKey::from_seed(&[4u8; 32]);
        let new_fp = ryeos_engine::trust::compute_fingerprint(&new.public_key());
        let directory = crate::offline_operation::authorized_keys_dir(node.path());
        let lock = StateLock::acquire(&default_lock_path(node.path())).unwrap();
        let request = "e".repeat(64);
        reissue_operator_grant(
            node.path(),
            &lock,
            &node.key,
            &new.public_key(),
            &old_fp,
            &request,
            None,
        )
        .unwrap();
        // An earlier build's half-done rotation: the old grant is back.
        std::fs::write(directory.join(format!("{old_fp}.toml")), b"x").unwrap();
        let error = reissue_operator_grant(
            node.path(),
            &lock,
            &node.key,
            &new.public_key(),
            &old_fp,
            &request,
            None,
        )
        .unwrap_err();
        assert_eq!(error_code(&error), "key_rotation_old_grant_remains");
        assert!(directory.join(format!("{old_fp}.toml")).exists());
        assert!(directory.join(format!("{new_fp}.toml")).exists());
    }

    #[test]
    fn an_operator_rotation_needs_the_new_genesis_and_never_installs_the_new_key() {
        let node = Node::new();
        let old_fp = node.with_operator();
        let prepared = prepare_rotation(node.path(), RotatedKey::Operator).unwrap();
        let statement = String::from_utf8(prepared.statement.clone()).unwrap();
        let error = node
            .rotate_with(RotatedKey::Operator, "req-1", &old_fp, &statement, None)
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("carries the new genesis"),
            "{error:#}"
        );
        assert!(prepared.genesis.is_some());
        assert_eq!(node.installed(RotatedKey::Operator), old_fp);
    }

    #[test]
    fn a_rotation_moves_a_grant_that_states_custody_only_with_the_new_keys_custody_stated() {
        use ryeos_engine::trust::KeyCustody;
        let node = Node::new();
        let old = ryeos_node_runtime::identity::Issuance::genesis(
            ryeos_node_runtime::grant_body::test_identity(),
        )
        .with_receiver_custody(KeyCustody::NodeVolumeFile);
        let new = lillux::crypto::generate_signing_key();
        let new_fp = ryeos_engine::trust::compute_fingerprint(&new.public_key());
        let issue = |stated| rotated_issuance(node.path(), &node.key, &old, &new_fp, stated);

        // The new key is on no volume and no record states it: a statement
        // is needed, and is refused when it is absent.
        let error = issue(None).unwrap_err();
        assert!(
            error.to_string().contains("rotation_custody_unknown"),
            "{error:#}"
        );
        // A key held on its holder's device is taken as stated.
        let issued = issue(Some(KeyCustody::File)).unwrap();
        assert_eq!(issued.custody, Some(KeyCustody::File));
        // A key the node finds on its own volume is that, whatever is
        // stated: a statement that differs is a conflict, the same answer
        // live pass-on gives.
        let on_volume = node.with_operator();
        assert_eq!(
            rotated_issuance(node.path(), &node.key, &old, &on_volume, None)
                .unwrap()
                .custody,
            Some(KeyCustody::NodeVolumeFile)
        );
        let error = rotated_issuance(
            node.path(),
            &node.key,
            &old,
            &on_volume,
            Some(KeyCustody::File),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("rotation_custody_conflict"),
            "{error:#}"
        );
        // A grant that states no custody needs none.
        let plain = ryeos_node_runtime::identity::Issuance::genesis(
            ryeos_node_runtime::grant_body::test_identity(),
        );
        assert_eq!(
            rotated_issuance(node.path(), &node.key, &plain, &new_fp, None)
                .unwrap()
                .custody,
            None
        );
    }

    #[test]
    fn a_succession_statement_carries_the_stated_custody_and_older_ones_still_read() {
        let old = lillux::crypto::generate_signing_key();
        let new = lillux::crypto::generate_signing_key();
        let statement = SuccessionStatement::new(
            &ryeos_engine::trust::compute_fingerprint(&old.public_key()),
            &new.public_key(),
            "2026-12-20T00:00:00Z",
        );
        let plain = statement.clone().render_signed(&old).unwrap();
        assert!(!plain.contains("custody"));
        assert_eq!(
            SuccessionStatement::parse_unverified(&plain)
                .unwrap()
                .custody,
            None
        );
        let stated = statement
            .with_custody(Some(ryeos_engine::trust::KeyCustody::File))
            .render_signed(&old)
            .unwrap();
        assert_eq!(
            SuccessionStatement::parse_unverified(&stated)
                .unwrap()
                .custody,
            Some(ryeos_engine::trust::KeyCustody::File)
        );
    }

    #[test]
    fn key_ages_report_every_registry_key_with_its_pin_time() {
        let node = Node::new();
        node.with_key(RotatedKey::Operator, SignerScope::operator_default());
        node.with_key(RotatedKey::Authoring, SignerScope::authoring_default());
        let now = lillux::time::unix_secs_now();
        let ages = key_ages(node.path(), now + 3 * 86_400).unwrap();
        let roles = ages.iter().map(|a| a.role.as_str()).collect::<Vec<_>>();
        assert_eq!(roles, ["node", "authoring", "operator"]);
        let authoring = ages.iter().find(|a| a.role == "authoring").unwrap();
        assert_eq!(authoring.source, "registry_event");
        assert_eq!(authoring.status, "active");
        assert!(authoring.since.is_some());
        assert_eq!(authoring.age_days, Some(3));
        let node_row = ages.iter().find(|a| a.role == "node").unwrap();
        assert_eq!(node_row.status, "implicit");
    }
}
