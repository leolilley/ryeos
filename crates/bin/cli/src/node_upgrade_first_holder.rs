//! `ryeos node upgrade`: what an init would add to the first holder's grant.

use std::path::Path;

/// What an init over this node would add to the first holder's grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstHolderAdditions {
    pub scopes: Vec<String>,
    pub confirmation: String,
}

/// The top-up of the first holder's grant an init would offer, by the same
/// function init computes its digest with. A node whose identity or grants
/// cannot be read here, or whose first holder's grant is not live, offers none.
pub(crate) fn detect(app_root: &Path) -> Option<FirstHolderAdditions> {
    let node = ryeos_node_runtime::identity::NodeIdentity::load(
        &app_root.join(".ryeos/node/identity/private_key.pem"),
    )
    .ok()?;
    let holder = ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(app_root)
        .ok()?
        .fingerprint()
        .to_owned();
    let plan = ryeos_node::init::first_holder_top_up::plan(
        app_root,
        &node,
        &holder,
        lillux::time::unix_secs_now(),
    )
    .ok()??;
    Some(FirstHolderAdditions {
        scopes: plan
            .additions
            .iter()
            .map(|addition| addition.scope.clone())
            .collect(),
        confirmation: plan.confirmation,
    })
}
