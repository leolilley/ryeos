//! Node policy files changed on a stopped node.
//!
//! The log's signed head records the policy generation's files as the node
//! last published them. A policy edit is not taken from the file: `ryeos
//! node sign-edit` on a policy member queues a `node.policy-apply` request
//! for that member's edited body, signed by the key it is given, and leaves
//! the edited file in place. The start applies queued requests first, so a
//! request the one check admits republishes the generation with the edit as
//! one logged act. At the settle that follows, every policy file must be the
//! one the head records: a hand edit with no request, a request the node
//! refused, or an older generation put back stops the start, naming the
//! files.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow};
use ryeos_node_runtime::authority_log::SignedHead;
use ryeos_node_runtime::identity::NodeIdentity;

pub use ryeos_node_runtime::authority_log::node_policies::NODE_POLICIES_DIR;

use super::EditRefusal;

/// The policy files the verified head of the node at `app_root` records,
/// by name and digest; none when the log has no head, or a head signed
/// before the log recorded policies.
pub fn logged_node_policies(app_root: &Path) -> Result<Option<BTreeMap<String, String>>> {
    let node_key = NodeIdentity::load_public_identity(
        &ryeos_engine::trust::node_public_identity_path(app_root),
    )?
    .verified_key()?
    .1;
    let log = ryeos_node_runtime::authority_log::AuthorityLog::open_read(app_root, &node_key)?;
    Ok(log.head().and_then(|head| head.body.node_policies.clone()))
}

/// Refuse the start when a policy file differs from the files the verified
/// head records, naming each one.
pub(super) fn check_policy_files(app_root: &Path, head: Option<&SignedHead>) -> Result<()> {
    let Some(logged) = head.and_then(|head| head.body.node_policies.as_ref()) else {
        return Ok(());
    };
    let live = ryeos_node_runtime::act_applier::tree_members(&app_root.join(NODE_POLICIES_DIR))?
        .unwrap_or_default();
    let stray =
        ryeos_node_runtime::node_policy::generation::policy_files_not_logged(&live, logged, None);
    if stray.is_empty() {
        return Ok(());
    }
    Err(anyhow!(EditRefusal::PolicyNotLogged {
        files: stray
            .iter()
            .map(|name| Path::new(NODE_POLICIES_DIR)
                .join(name)
                .display()
                .to_string())
            .collect(),
    }))
}

/// A policy member edited by hand, as `ryeos node sign-edit` queues it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEdit {
    /// The member file, under the app root.
    pub file: PathBuf,
    /// The policy section the member holds.
    pub section: String,
    /// The edited body: the file without its signature line.
    pub body: Vec<u8>,
}

/// Read the policy member `file` of the node at `app_root` as an edit: the
/// section it holds and its body without a signature line. A file that is
/// not a member of the node's policy directory is not a policy edit.
pub fn read_policy_edit(app_root: &Path, file: &Path) -> Result<Option<PolicyEdit>> {
    let Ok(policies) = std::fs::canonicalize(app_root.join(NODE_POLICIES_DIR)) else {
        return Ok(None);
    };
    let parent = file
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if std::fs::canonicalize(parent).ok().as_deref() != Some(policies.as_path()) {
        return Ok(None);
    }
    let name = file
        .file_name()
        .context("the file to sign names no file")?
        .to_string_lossy()
        .into_owned();
    let section = name
        .strip_suffix(".yaml")
        .filter(|section| !section.starts_with('_'))
        .with_context(|| {
            format!(
                "{} is not a policy member: only a section's `<section>.yaml` is edited",
                file.display()
            )
        })?
        .to_owned();
    ryeos_node_runtime::node_policy::generation::validate_policy_name(
        "node policy section",
        &section,
    )?;
    let target = policies.join(&name);
    let bytes = lillux::read_regular_file_bounded_no_follow(&target, 256 * 1024)?;
    let text = String::from_utf8(bytes).context("the policy member is not UTF-8")?;
    let body = lillux::signature::strip_signature_lines_with_envelope(&text, "#", None);
    Ok(Some(PolicyEdit {
        file: target,
        section,
        body: body.into_bytes(),
    }))
}

/// What `ryeos node sign-edit` queued for a policy member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedPolicyEdit {
    pub file: PathBuf,
    pub section: String,
    /// The queued request's digest.
    pub request_digest: String,
    /// The generation the request publishes.
    pub policy_generation: String,
    pub signer: String,
    /// The same request was already in the inbox.
    pub already_queued: bool,
    /// The request queued, with its input bytes by digest.
    pub request: super::super::contract::SignedRequest,
    pub inputs: BTreeMap<String, Vec<u8>>,
}

/// Queue `edit` into the inbox of the stopped node at `app_root` as a
/// `node.policy-apply` request signed by `key`, against the facts the node
/// stands at now, and leave the edited file in place. The request names the
/// signer's authority as the node reports it: the local operator, or the
/// grant the signer holds there. The node judges it at its next start with
/// the one check, like any offline request.
pub fn queue_policy_edit(
    app_root: &Path,
    edit: &PolicyEdit,
    key: &lillux::crypto::Ed25519SigningKey,
) -> Result<QueuedPolicyEdit> {
    use super::super::{deliver, facts, handlers, limits, sign, table};
    let node = super::super::apply::node_identity(app_root)
        .map_err(|error| anyhow!("{error}"))?
        .context("the node has no identity; it is not initialized")?;
    let signer = lillux::signature::compute_fingerprint(&key.public_key());
    let report = deliver::facts_report(app_root, &node, Some(&signer))?;
    let remote = signer_authority(&report, &signer)?;
    let spec = table::lookup(POLICY_APPLY).context("this build has no node.policy-apply")?;
    let reported = report
        .get("facts")
        .and_then(serde_json::Value::as_object)
        .context("the node's facts report has no facts")?;
    let mut pins = BTreeMap::new();
    for fact in facts::MANDATORY_FACTS.iter().chain(spec.preconditions) {
        let value = reported
            .get(*fact)
            .and_then(serde_json::Value::as_str)
            .with_context(|| format!("the node's facts report has no `{fact}`"))?;
        pins.insert((*fact).to_owned(), value.to_owned());
    }
    let policy_generation =
        handlers::prospective_policy_apply_digest(app_root, &edit.section, &edit.body)?;
    let delivery = sign::sign_request_now(
        sign::SignDraft {
            node_fingerprint: node.fingerprint().to_owned(),
            operation: POLICY_APPLY.to_owned(),
            arguments: serde_json::to_value(handlers::PolicyApplyArguments {
                section: edit.section.clone(),
            })?,
            inputs: BTreeMap::from([("policy".to_owned(), edit.body.clone())]),
            expected_result: BTreeMap::from([(
                "policy_generation".to_owned(),
                policy_generation.clone(),
            )]),
            pins,
            limits: limits::from_report(&report)?,
            lifetime_minutes: None,
            remote,
        },
        key,
    )?;
    let inputs = delivery.input_bytes()?;
    let accepted = deliver::accept(
        app_root,
        &node,
        &signer,
        &delivery.request,
        &inputs,
        lillux::time::unix_secs_now(),
        // The command writes the node's own inbox on this machine.
        true,
    )
    .map_err(|error| match error {
        deliver::DeliveryError::Refused(refusal) => {
            anyhow!("the node refused the request: {refusal}")
        }
        deliver::DeliveryError::Failed(error) => error,
    })?;
    Ok(QueuedPolicyEdit {
        file: edit.file.clone(),
        section: edit.section.clone(),
        request_digest: accepted.request_digest,
        policy_generation,
        signer,
        already_queued: accepted.already_queued,
        request: delivery.request,
        inputs,
    })
}

const POLICY_APPLY: &str = "node.policy-apply";

/// The authority `signer` signs under on this node, from the facts report
/// read for it: `None` for a key on this machine (the local operator or a
/// local client), or the remote grant it holds.
fn signer_authority(
    report: &serde_json::Value,
    signer: &str,
) -> Result<Option<super::super::sign::RemoteSigner>> {
    let reported = report
        .get("signer")
        .filter(|value| value.is_object())
        .context("the node's facts report does not say what authority the key holds")?;
    let text = |field: &str| reported.get(field).and_then(serde_json::Value::as_str);
    anyhow::ensure!(
        text("fingerprint") == Some(signer),
        "the node's facts report was read for another key"
    );
    // A key on this machine, the operator or a local client, names no grant.
    if reported.get("local_operator") == Some(&serde_json::Value::Bool(true))
        || (text("principal_class") == Some("local_client") && text("grant_digest").is_some())
    {
        return Ok(None);
    }
    let (Some(grant_digest), Some(origin_site_id)) = (text("grant_digest"), text("origin_site_id"))
    else {
        anyhow::bail!(
            "offline_operation_signer_ungranted: the node holds no grant {signer} can sign a policy-apply request under ({})",
            text("grant_error_code")
                .or(text("principal_class"))
                .unwrap_or("no grant")
        );
    };
    Ok(Some(super::super::sign::RemoteSigner {
        grant_digest: grant_digest.to_owned(),
        origin_site_id: origin_site_id.to_owned(),
    }))
}
