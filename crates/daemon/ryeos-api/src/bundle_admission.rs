//! Admitting an installed bundle's command items on a node that applies the
//! install itself, as the identity the service gate judged.

use anyhow::{Context as _, Result};
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::act_applier::{ActRefusal, Admission, Applier};
use ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy;
use ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority;

/// Write the admission record of `bundle`, just installed under the app
/// root, as an act of the identity the gate judged for `ctx`.
pub(crate) fn admit_installed(state: &AppState, ctx: &HandlerContext, bundle: &str) -> Result<()> {
    let grant = ctx.grant_at_gate();
    let identity = grant
        .identity
        .clone()
        .context("bundle_install_no_installer: the call carries no identity to admit the bundle's commands as")?;
    let installer = ryeos_node_runtime::bundle_admission::Installer { identity, grant };
    let app_root = &state.config.app_root;
    let retention = state
        .node_policy
        .require::<AuthorityLogPolicy>()?
        .retention();
    let applier = Applier {
        app_root,
        held: state.controller_lifetime.as_ref(),
        node_key: state.identity.signing_key(),
        retention: Some(&retention),
        now: lillux::time::unix_secs_now(),
    };
    let bundle_root = app_root
        .join(ryeos_engine::AI_DIR)
        .join("bundles")
        .join(bundle);
    ryeos_node_runtime::bundle_admission::admit_installed_bundle(
        &applier,
        Admission::Gated,
        &installer,
        &state
            .node_policy
            .require::<CommandRegistrationAuthority>()?
            .runtime_policy(),
        bundle,
        &bundle_root,
    )
    .map(|_| ())
    .map_err(|refusal| match refusal {
        ActRefusal::Failed(error) => error,
        other => anyhow::anyhow!("{other}"),
    })
}
