//! A stopped-node operation's authority act, applied through the node's one
//! act applier: the signer is judged again by the one check for the
//! operation's exact scope, and the change and its log entry are written as
//! one transaction.

use anyhow::{Context as _, Result, anyhow};
use ryeos_node_runtime::act_applier::{Act, ActRefusal, Admission, Applier};
use ryeos_node_runtime::authority_log::Envelope;
use ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy;

use super::table::{HandlerContext, lookup};

/// Apply `act` as the signer of `ctx`'s request.
pub(super) fn apply(ctx: &HandlerContext<'_>, act: Act) -> Result<Envelope> {
    let mut envelopes = apply_each(ctx, vec![act])?;
    Ok(envelopes.remove(0))
}

/// Apply `acts` in order as the signer of `ctx`'s request, judged once.
/// None to apply judges nothing and writes nothing.
pub(super) fn apply_each(ctx: &HandlerContext<'_>, acts: Vec<Act>) -> Result<Vec<Envelope>> {
    if acts.is_empty() {
        return Ok(Vec::new());
    }
    let keys_dir = super::envelope::authorized_keys_dir(ctx.app_root);
    let spec = lookup(&ctx.request.operation)
        .with_context(|| format!("no operation `{}`", ctx.request.operation))?;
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
    let retention = AuthorityLogPolicy::load_offline(ctx.app_root, ctx.node)
        .context("read the authority log's retention")?
        .retention();
    let scope = spec.scope();
    Applier {
        app_root: ctx.app_root,
        held: ctx.state_lock,
        node_key: ctx.node.signing_key(),
        retention: &retention,
        now: lillux::time::unix_secs_now(),
    }
    .apply_each(
        Admission::Offline {
            authorized_keys_dir: &keys_dir,
            node: ctx.node,
            grant: &grant,
            scope: &scope,
            local_socket: ctx.arrived_local,
        },
        acts,
    )
    .map_err(|refusal| match refusal {
        ActRefusal::Failed(error) => error,
        other => anyhow!("{other}"),
    })
}

/// The identity a key acts for, by the node's signer registry.
pub(super) fn identity_of(
    ctx: &HandlerContext<'_>,
    fingerprint: &str,
) -> Result<ryeos_state::principal_id::PrincipalId> {
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(ctx.app_root)
        .map_err(|error| anyhow!("load the node signer registry: {error}"))?;
    ryeos_node_runtime::identity::identity_of_key(&trust, fingerprint)
}
