//! Who a webhook handler's directive run belongs to.
//!
//! A handler route's tool may ask the daemon to run a directive its signed
//! route declared. That run is never the node's own: it belongs to the
//! identity that installed the bundle carrying the route, as the bundle's
//! node-signed admission record names it, and it runs only while a live grant
//! of that identity holds the directive's execute capability. The grant is
//! read at the call, so a grant narrowed or removed after the install refuses
//! the run.

use ryeos_state::principal_id::PrincipalId;

use crate::state::AppState;

/// Why a handler's directive run has no owner to run under. Each refusal has
/// its own stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandlerDirectiveRefusal {
    pub code: &'static str,
    pub message: String,
}

impl std::fmt::Display for HandlerDirectiveRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HandlerDirectiveRefusal {}

/// The authority a handler's directive run is admitted with: the key it acts
/// as, which acts for the installer, and exactly the capability to run the
/// one directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedDirectiveRun {
    pub acting_key: String,
    pub capabilities: Vec<String>,
    /// The installer: the identity the run's own root is stamped with.
    pub owner: PrincipalId,
}

/// The identity that installed `bundle`, from the node-signed admission
/// record.
fn installer_of(state: &AppState, bundle: &str) -> Result<PrincipalId, HandlerDirectiveRefusal> {
    let record = ryeos_node_runtime::bundle_admission::read_record(
        &state.config.app_root,
        bundle,
        state.identity.verifying_key(),
    )
    .map_err(|error| HandlerDirectiveRefusal {
        code: "handler_directive_owner_unrecorded",
        message: format!(
            "bundle `{bundle}` has no admission record naming who installed it: {error:#}"
        ),
    })?;
    record
        .installer
        .parse::<PrincipalId>()
        .map_err(|error| HandlerDirectiveRefusal {
            code: "handler_directive_owner_unrecorded",
            message: format!(
                "bundle `{bundle}`'s admission record names no valid installer: {error}"
            ),
        })
}

/// Admit the directive `directive_ref` a handler route's tool (an item of
/// `bundle`) asked to run: its owner is the bundle's installer, judged now.
pub fn own_declared_directive(
    state: &AppState,
    bundle: &str,
    directive_ref: &str,
) -> Result<OwnedDirectiveRun, HandlerDirectiveRefusal> {
    let installer = installer_of(state, bundle)?;
    let (kind, subject) = directive_ref
        .split_once(':')
        .unwrap_or(("directive", directive_ref));
    let capability = ryeos_runtime::authorizer::canonical_cap(kind, subject, "execute");
    let capabilities = vec![capability];
    let key = crate::launch_authority::identity_holding_key(state, &installer, &capabilities, None)
        .map_err(|error| HandlerDirectiveRefusal {
            code: "handler_directive_owner_unavailable",
            message: format!("the installer's grant could not be read: {error:#}"),
        })?
        .ok_or_else(|| HandlerDirectiveRefusal {
            code: "handler_directive_owner_not_granted",
            message: format!(
                "the identity that installed `{bundle}` holds no live grant to run `{directive_ref}`"
            ),
        })?;
    Ok(OwnedDirectiveRun {
        acting_key: format!("fp:{key}"),
        capabilities,
        owner: installer,
    })
}

/// The step a callback takes before it judges a directive a calling tool names:
/// when `caps` hold the declaration of `item_id` (the tool's route listed it),
/// the run is admitted for the installer of the bundle `root_item_ref` belongs
/// to. `None` leaves the callback exactly as it came, so a directive the route
/// did not declare meets the ordinary capability check.
pub fn admit_declared_directive(
    state: &AppState,
    item_id: &str,
    root_item_ref: Option<&str>,
    caps: &[String],
) -> Result<Option<OwnedDirectiveRun>, HandlerDirectiveRefusal> {
    if !caps.contains(&crate::route_handler_principal::declared_dispatch_cap(
        item_id,
    )) {
        return Ok(None);
    }
    let bundle = root_item_ref
        .and_then(crate::callback_token::effective_bundle_id_from_item_ref)
        .filter(|bundle| !bundle.is_empty())
        .ok_or_else(|| HandlerDirectiveRefusal {
            code: "handler_directive_owner_unrecorded",
            message: "the calling tool names no bundle whose installer could own the run"
                .to_owned(),
        })?;
    own_declared_directive(state, &bundle, item_id).map(Some)
}
