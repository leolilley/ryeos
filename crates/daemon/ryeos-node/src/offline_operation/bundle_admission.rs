//! Admitting the command items of a bundle a stopped-node operation just
//! installed: the signer is judged again by the one check for the
//! operation's scope, and the node's admission record for the bundle is
//! written as that signer's act.

use anyhow::Result;
use ryeos_node_runtime::act_applier::ActRefusal;
use ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority;

use super::table::HandlerContext;

/// Admit the command items of `bundle`, installed under the app root.
pub(super) fn admit_installed(ctx: &HandlerContext<'_>, bundle: &str) -> Result<()> {
    let authority = CommandRegistrationAuthority::load_offline(ctx.app_root, ctx.node)?;
    let root = ctx
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("bundles")
        .join(bundle);
    ryeos_node_runtime::bundle_admission::require_registration_authority(&authority, bundle, &root)
        .map_err(|refusal| match refusal {
            ActRefusal::Failed(error) => error,
            other => anyhow::anyhow!("{other}"),
        })?;
    let actor = super::act::identity_of(ctx, &ctx.request.signer_fingerprint)?;
    let act = ryeos_node_runtime::bundle_admission::admission_act(
        ctx.app_root,
        ctx.node.signing_key(),
        bundle,
        &root,
        actor,
        &[],
    )?;
    super::act::apply(ctx, act)?;
    Ok(())
}
