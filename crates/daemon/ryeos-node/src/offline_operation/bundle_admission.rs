//! Admitting the command items of a bundle a stopped-node operation just
//! installed: the signer is judged by the one check for every capability the
//! commands' claims need, and the node's admission record for the bundle is
//! written as that signer's act.

use anyhow::Result;
use ryeos_node_runtime::act_applier::ActRefusal;
use ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority;

use super::table::HandlerContext;

/// Admit the command items of `bundle`, installed under the app root.
pub(super) fn admit_installed(ctx: &HandlerContext<'_>, bundle: &str) -> Result<()> {
    let policy =
        CommandRegistrationAuthority::load_offline(ctx.app_root, ctx.node)?.runtime_policy();
    let root = ctx
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("bundles")
        .join(bundle);
    let installer = ryeos_node_runtime::bundle_admission::installer_for_key(
        ctx.app_root,
        ctx.node,
        &ctx.request.signer_fingerprint,
        ctx.arrived_local,
    )?;
    let capabilities = ryeos_node_runtime::bundle_admission::judge_installer(
        &policy, &installer, &root,
    )
    .map_err(|refusal| match refusal {
        ActRefusal::Failed(error) => error,
        other => anyhow::anyhow!("{other}"),
    })?;
    let act = ryeos_node_runtime::bundle_admission::admission_act(
        ctx.app_root,
        ctx.node.signing_key(),
        bundle,
        &root,
        installer.identity,
        &capabilities,
    )?;
    super::act::apply(ctx, act)?;
    Ok(())
}
