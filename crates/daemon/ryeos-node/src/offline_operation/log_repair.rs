//! `node.authority-log.repair`: truncate a broken authority log at the break
//! the stopped node's `authority-log examine` named, and log the repair there.
//!
//! The request names the position it truncates at, the envelope hash it keeps
//! through and the digest of the bytes it drops; each is compared with a fresh
//! scan under the state lock and the act lock before anything is written. The
//! signer is judged again by the one check for this operation's exact scope,
//! and its own grant must be one the kept entries record. The repair entry
//! carries the signed request, so it explains itself after the signer's grant
//! ends.

use anyhow::{Context as _, Result, anyhow, ensure};
use ryeos_node_runtime::act_applier::{Admission, Applier, LogRepairRefusal};
use ryeos_node_runtime::authority_log::repair::{REPAIR_KIND, RepairExpect};
use ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy;
use serde::Deserialize;
use serde_json::{Value, json};

use super::table::{HandlerContext, lookup};

/// What a repair request names.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogRepairArguments {
    pub truncate_at: u64,
    pub kept_hash: String,
    pub dropped_digest: String,
}

impl LogRepairArguments {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.truncate_at >= 1,
            "truncate_at must be a position, 1 or more"
        );
        ensure!(
            lillux::valid_hash(&self.kept_hash) && lillux::valid_hash(&self.dropped_digest),
            "kept_hash and dropped_digest must be lowercase SHA-256 digests"
        );
        Ok(())
    }
}

pub(super) fn validate(request: &super::contract::RequestBody) -> Result<()> {
    serde_json::from_value::<LogRepairArguments>(request.arguments.clone())?.validate()
}

/// The repair, or the result it already made for this request.
pub(super) fn repair_authority_log(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: LogRepairArguments = ctx.arguments()?;
    arguments.validate()?;
    if let Some(done) = already_repaired(ctx)? {
        return Ok(done);
    }
    let keys_dir = super::envelope::authorized_keys_dir(ctx.app_root);
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        &ctx.request.signer_fingerprint,
        &keys_dir,
        ctx.node,
    )?
    .with_context(|| {
        format!(
            "{} holds no grant on this node",
            ctx.request.signer_fingerprint
        )
    })?;
    let spec = lookup(&ctx.request.operation)
        .with_context(|| format!("no operation `{}`", ctx.request.operation))?;
    let scope = spec.scope();
    let retention = AuthorityLogPolicy::load_offline(ctx.app_root, ctx.node)
        .ok()
        .map(|policy| policy.retention());
    let signer_key = match ctx.request.signer_fingerprint.strip_prefix("fp:") {
        Some(_) => ctx.request.signer_fingerprint.clone(),
        None => format!("fp:{}", ctx.request.signer_fingerprint),
    };
    let envelope = Applier {
        app_root: ctx.app_root,
        held: ctx.state_lock,
        node_key: ctx.node.signing_key(),
        retention: retention.as_ref(),
        now: lillux::time::unix_secs_now(),
    }
    .repair_log(
        Admission::Offline {
            authorized_keys_dir: &keys_dir,
            node: ctx.node,
            grant: &grant,
            scope: &scope,
            local_socket: ctx.arrived_local,
        },
        &RepairExpect {
            truncate_at: arguments.truncate_at,
            kept_hash: arguments.kept_hash.clone(),
            dropped_digest: arguments.dropped_digest.clone(),
        },
        super::act::identity_of(ctx, &ctx.request.signer_fingerprint)?,
        &signer_key,
        &grant.source_file_hash,
        json!({
            "request": ctx.signed,
            "request_digest": ctx.request_digest,
            "signer": signer_key,
        }),
    )
    .map_err(|refusal| match refusal {
        LogRepairRefusal::Judged(refusal) => anyhow!("{refusal}"),
        LogRepairRefusal::Repair(refusal) => anyhow!("{refusal}"),
    })?;
    Ok(json!({
        "repaired_at": envelope.seq,
        "envelope_hash": envelope.hash()?,
    }))
}

/// The result of a repair this request already made: its entry stands in the
/// log, carrying this request's digest.
fn already_repaired(ctx: &HandlerContext<'_>) -> Result<Option<Value>> {
    let Ok(log) = ryeos_node_runtime::authority_log::AuthorityLog::open_read(
        ctx.app_root,
        &ctx.node.verifying_key().clone(),
    ) else {
        return Ok(None);
    };
    for entry in log.entries() {
        let made_here = entry.envelope.kind == REPAIR_KIND
            && entry
                .body
                .as_ref()
                .and_then(|body| body.act.get("request_digest"))
                .and_then(Value::as_str)
                == Some(ctx.request_digest);
        if made_here {
            return Ok(Some(json!({
                "repaired_at": entry.envelope.seq,
                "envelope_hash": entry.envelope.hash()?,
            })));
        }
    }
    Ok(None)
}
