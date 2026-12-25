//! Operator admission shared by node-local and remotely hosted workflows.
//!
//! The target node's local operator and an origin-bound forwarded operator are
//! distinct authorities. Only the former may cause this node to load and use
//! its local operator private key; the latter is admitted solely by verified
//! node-signed public-key grants and source-node forwarding proof.

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};

use crate::handler_context::HandlerContext;
use crate::state::AppState;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;

/// Exact target-node operator grant retained by a remotely adopted execution.
/// The node-signed grant remains revocable; this value binds admission and the
/// launch capsule to the exact grant generation and target-derived scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedOperatorAuthority {
    pub owner_principal: String,
    pub origin_site_id: String,
    pub principal_class: AuthorizedKeyPrincipalClass,
    pub grant_digest: String,
    pub scopes: Vec<String>,
}

impl AdmittedOperatorAuthority {
    pub fn validate(&self) -> anyhow::Result<()> {
        let fingerprint = self
            .owner_principal
            .strip_prefix("fp:")
            .ok_or_else(|| anyhow::anyhow!("admitted operator principal is not canonical"))?;
        if let Err(error) = lillux::crypto::Fingerprint::parse(fingerprint) {
            bail!("admitted operator authority is not canonical: {error}");
        }
        if !lillux::valid_hash(&self.grant_digest)
            || self.origin_site_id.is_empty()
            || self.principal_class == AuthorizedKeyPrincipalClass::RemoteNode
        {
            bail!("admitted operator authority is not canonical");
        }
        ryeos_node_runtime::identity::validate_canonical_site_id(&self.origin_site_id)?;
        let mut scopes = self.scopes.clone();
        for scope in &scopes {
            ryeos_runtime::authorizer::validate_scope_pattern(scope)
                .map_err(|error| anyhow::anyhow!("admitted operator scope is invalid: {error}"))?;
        }
        scopes.sort();
        scopes.dedup();
        if scopes != self.scopes {
            bail!("admitted operator scopes are not canonical");
        }
        Ok(())
    }

    pub fn handler_context(&self) -> HandlerContext {
        HandlerContext::new_with_authority(
            self.owner_principal.clone(),
            self.scopes.clone(),
            true,
            Some(self.principal_class),
            (self.principal_class == AuthorizedKeyPrincipalClass::RemotePrincipal)
                .then(|| self.origin_site_id.clone()),
        )
    }

    /// Require the retained launch capability ceiling to be a subset of this
    /// target grant. Pattern-to-pattern comparison is intentionally
    /// conservative: each retained grant must itself be covered by one
    /// current target grant pattern.
    pub fn require_covers(&self, retained: &[String]) -> anyhow::Result<()> {
        self.validate()?;
        for scope in retained {
            ryeos_runtime::authorizer::validate_scope_pattern(scope)
                .map_err(|error| anyhow::anyhow!("retained execution scope is invalid: {error}"))?;
            if !self
                .scopes
                .iter()
                .any(|granted| ryeos_state::capability::pattern_covers(granted, scope))
            {
                bail!("target operator grant does not cover retained execution scope `{scope}`");
            }
        }
        Ok(())
    }
}

/// The refusal a caller that is not the operator gets: a stable code with a 403
/// so a non-operator never reads it as a node fault. The sentence stays the
/// context of the error, so a log or a test reads it as before.
fn not_operator(code: &str, message: &str) -> anyhow::Error {
    anyhow::Error::new(crate::handler_error::typed_refusal(code, 403, message))
        .context(message.to_owned())
}

/// The key a plan was requested by: a local principal's own key, or a
/// delegated request's calling key.
pub fn requesting_key(requested_by: &ryeos_engine::contracts::EffectivePrincipal) -> &str {
    match requested_by {
        ryeos_engine::contracts::EffectivePrincipal::Local(principal) => {
            principal.fingerprint.as_str()
        }
        ryeos_engine::contracts::EffectivePrincipal::Delegated(delegated) => {
            delegated.caller_fingerprint.as_str()
        }
    }
}

/// Whether `key` (`fp:<hex>`) may receive the node's own secrets: the
/// configured operator key, or a key this node's signer registry holds as an
/// active `Operator`-role signer. A retired or revoked signer is refused, and
/// so is a key that reaches the operator's principal only by a pinned record
/// with no signer entry of its own: a record carries ownership, not
/// authority.
pub fn may_receive_node_secrets(
    app_root: &std::path::Path,
    trust_store: &ryeos_engine::trust::TrustStore,
    key: &str,
) -> bool {
    is_operator_key(app_root, trust_store, key)
}

/// Whether `key` (`fp:<hex>`) is the node's configured operator key or a key
/// this node's signer registry holds as an active `Operator`-role signer. A
/// retired or revoked signer is not, and neither is a key that reaches the
/// operator's principal only by a pinned record: a record carries ownership,
/// not authority, and a device key the record adds acts only on its own
/// grant. A failure to load the operator identity is never the operator.
///
/// This is the one operator judgement. It is key-only, so it serves places
/// with no request context to read a grant class from (a launch plan, a
/// resumed run, a Surface open) as well as handler admission.
pub fn is_operator_key(
    app_root: &std::path::Path,
    trust_store: &ryeos_engine::trust::TrustStore,
    key: &str,
) -> bool {
    // Callers pass a key as `fp:<hex>` or as the bare fingerprint (request
    // authentication strips the prefix); both name the same key.
    let bare = key.strip_prefix("fp:").unwrap_or(key);
    if bare.is_empty() {
        return false;
    }
    let canonical = format!("fp:{bare}");
    if ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(app_root)
        .is_ok_and(|operator| operator.is_key(&canonical))
    {
        return true;
    }
    trust_store.signer(bare).is_some_and(|record| {
        record.role == ryeos_engine::trust::SignerRole::Operator
            && record.status == ryeos_engine::trust::SignerStatus::Active
    })
}

impl crate::vault::NodeSecretRecipients for AppState {
    /// A key passes [`may_receive_node_secrets`]. A declared handler route's
    /// principal passes only in its own root dispatch, and only while the
    /// route is registered now: a route removed or changed since the launch no
    /// longer matches.
    fn may_receive_node_secrets(&self, recipient: crate::vault::SecretRecipient<'_>) -> bool {
        may_receive_node_secrets(
            &self.config.app_root,
            &self.engine.trust_store,
            recipient.principal,
        ) || (recipient.lineage == crate::vault::RecipientLineage::RootExecution
            && self.route_handlers.is_registered(recipient.principal))
    }
}

/// Require the app root's exact local configured operator.
pub fn require_local_configured_operator(
    state: &AppState,
    context: &HandlerContext,
) -> anyhow::Result<String> {
    context
        .require_verified()
        .map_err(|error| anyhow::anyhow!(error))?;
    if context.authorized_key_class != Some(AuthorizedKeyPrincipalClass::LocalClient)
        || context.authenticated_origin_site_id.is_some()
    {
        return Err(not_operator(
            "local_operator_required",
            "action requires a local_client configured operator",
        ));
    }
    let operator =
        ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(&state.config.app_root)
            .context("load configured local operator identity")?;
    if !operator.is_key(&context.fingerprint) {
        return Err(not_operator(
            "local_operator_required",
            "local action requires the configured local operator",
        ));
    }
    Ok(operator.fingerprint().to_owned())
}

/// How much of a service's answer the acting key may see. A key the node
/// admits as its operator (the configured local operator, or a verified,
/// origin-bound remote principal forwarded as one) sees the whole answer; any
/// other verified key sees the tiers a service declares for principals; no
/// verified key sees the public tier. The class comes from the key and its
/// grant only: never from the kind of client holding the key. A failure to
/// establish the operator is not the operator.
pub fn disclosure_class_for(
    state: &AppState,
    context: &HandlerContext,
) -> ryeos_node_runtime::disclosure::DisclosureClass {
    use ryeos_node_runtime::disclosure::DisclosureClass;
    if context.require_verified().is_err() {
        // No verified key. A live browser session holds the grant the node
        // minted for it, carried in its own field; that makes it a principal.
        // Any other caller with no verified key is the public.
        return if context.minted_session_grant().is_some() {
            DisclosureClass::Principal
        } else {
            DisclosureClass::Public
        };
    }
    if require_admitted_operator(state, context).is_ok() {
        return DisclosureClass::Operator;
    }
    DisclosureClass::Principal
}

/// The disclosure class of a live session that holds only a key: a key that
/// passes [`is_operator_key`] is the operator, any other key is a principal.
/// This agrees with [`disclosure_class_for`] for every key. The class comes
/// from the key alone, never from a flag the session carries. A failure to
/// load the operator is not the operator.
pub fn disclosure_class_for_key(
    state: &AppState,
    key: &str,
) -> ryeos_node_runtime::disclosure::DisclosureClass {
    use ryeos_node_runtime::disclosure::DisclosureClass;
    if is_operator_key(&state.config.app_root, &state.engine.trust_store, key) {
        DisclosureClass::Operator
    } else {
        DisclosureClass::Principal
    }
}

/// Require a verified key that passes [`is_operator_key`], arriving as a
/// local client or as an origin-bound `remote_principal`. Admission never reads
/// the target-local private key. Another key of the operator's principal is
/// not the operator: it acts only on its own grant.
pub fn require_admitted_operator(
    state: &AppState,
    context: &HandlerContext,
) -> anyhow::Result<String> {
    context
        .require_verified()
        .map_err(|error| anyhow::anyhow!(error))?;
    match (
        context.authorized_key_class,
        context.authenticated_origin_site_id.as_deref(),
    ) {
        (Some(AuthorizedKeyPrincipalClass::LocalClient), None) => {
            let fingerprint = canonical_key_fingerprint(&context.fingerprint)?;
            require_operator_key(
                state,
                &context.fingerprint,
                "action requires the configured operator key or an active operator signer",
            )?;
            Ok(fingerprint)
        }
        (Some(AuthorizedKeyPrincipalClass::RemotePrincipal), Some(_)) => {
            let fingerprint = remote_principal_fingerprint(context)?;
            require_operator_key(
                state,
                &context.fingerprint,
                "a remote_principal is an operator only if its own key is the configured operator key or an active operator signer here",
            )?;
            Ok(fingerprint)
        }
        (Some(AuthorizedKeyPrincipalClass::RemoteNode), _) => Err(not_operator(
            "operator_rejects_remote_node",
            "operator actions reject remote_node grants",
        )),
        (Some(AuthorizedKeyPrincipalClass::RemotePrincipal), None) => Err(not_operator(
            "operator_origin_proof_missing",
            "remote_principal request has no authenticated source-node forwarding proof",
        )),
        _ => Err(not_operator(
            "operator_class_required",
            "action requires an authenticated admitted-operator class",
        )),
    }
}

/// Admit the operator, or this node acting as itself. A node-owned schedule
/// fire presents the node's own principal as a verified caller with no
/// authenticated class and no forwarding origin. Any other key, including a
/// remote node's, is held to the operator rule and refused like a member.
pub fn require_admitted_operator_or_this_node(
    state: &AppState,
    context: &HandlerContext,
) -> anyhow::Result<()> {
    let is_this_node = context.require_verified().is_ok()
        && context.authenticated_origin_site_id.is_none()
        && matches!(
            context.authorized_key_class,
            None | Some(AuthorizedKeyPrincipalClass::LocalClient)
        )
        && (context.fingerprint == state.identity.principal_id()
            || context.fingerprint == state.identity.fingerprint());
    if is_this_node {
        return Ok(());
    }
    require_admitted_operator(state, context).map(drop)
}

/// Refuse with the typed `operator_key_required` unless `key` passes
/// [`is_operator_key`] on this node now.
fn require_operator_key(state: &AppState, key: &str, message: &str) -> anyhow::Result<()> {
    if is_operator_key(&state.config.app_root, &state.engine.trust_store, key) {
        return Ok(());
    }
    Err(not_operator("operator_key_required", message))
}

pub(crate) fn canonical_key_fingerprint(key: &str) -> anyhow::Result<String> {
    let fingerprint = key
        .strip_prefix("fp:")
        .ok_or_else(|| anyhow::anyhow!("operator principal is not canonical"))?;
    if let Err(error) = lillux::crypto::Fingerprint::parse(fingerprint) {
        bail!("operator fingerprint is not canonical: {error}");
    }
    Ok(fingerprint.to_owned())
}

fn remote_principal_fingerprint(context: &HandlerContext) -> anyhow::Result<String> {
    let fingerprint = context
        .fingerprint
        .strip_prefix("fp:")
        .ok_or_else(|| anyhow::anyhow!("remote operator principal is not canonical"))?;
    if let Err(error) = lillux::crypto::Fingerprint::parse(fingerprint) {
        bail!("remote operator fingerprint is not canonical: {error}");
    }
    Ok(fingerprint.to_owned())
}

/// Resolve the exact current node-signed grant behind an operator-owned
/// durable operation. Local-client grants remain bound to the app root's exact
/// local key; remote-principal grants remain bound to their configured origin.
pub fn admitted_operator_authority_digest(
    state: &AppState,
    operator_fingerprint: &str,
) -> anyhow::Result<String> {
    let grant = current_grant(state, operator_fingerprint, "durable operation owner")?;
    match grant.principal_class {
        AuthorizedKeyPrincipalClass::LocalClient => {
            require_operator_key(
                state,
                &format!("fp:{operator_fingerprint}"),
                &format!(
                    "the durable operation's local owner `fp:{operator_fingerprint}` is no longer the configured operator key or an active operator signer"
                ),
            )?;
        }
        AuthorizedKeyPrincipalClass::RemotePrincipal => {
            if grant.configured_origin_site_id.is_none() {
                bail!("remote operator grant lost its configured origin site");
            }
            require_operator_key(
                state,
                &format!("fp:{operator_fingerprint}"),
                &format!(
                    "the durable operation's owner `fp:{operator_fingerprint}` is no longer the configured operator key or an active operator signer"
                ),
            )?;
        }
        AuthorizedKeyPrincipalClass::RemoteNode => bail!("operator grant changed to remote_node"),
    }
    Ok(grant.source_file_hash)
}

/// Resolve the exact current grant for an explicitly named product owner.
///
/// A target-local operator may review and bind a literal to a consumer whose
/// selected products belong to another admitted operator. This constructor
/// keeps those roles separate: it proves the named owner is still admitted
/// and supplies only that grant's identity and capability ceiling for product
/// selection. It does not authorize the owner to perform the local bind.
pub fn admitted_operator_authority_for_principal(
    state: &AppState,
    operator_principal: &str,
) -> anyhow::Result<AdmittedOperatorAuthority> {
    admitted_operator_authority_for_named_role(state, operator_principal, "product owner")
}

/// Resolve the current grant for an explicitly named retained-binding owner.
/// This proves source ownership only; it does not authorize the caller to
/// perform the target-local import.
pub fn admitted_binding_owner_authority_for_principal(
    state: &AppState,
    operator_principal: &str,
) -> anyhow::Result<AdmittedOperatorAuthority> {
    admitted_operator_authority_for_named_role(state, operator_principal, "binding owner")
}

/// The current node-signed grant of `fingerprint`, or the reason there is none:
/// the grants directory is absent, or it holds no file for this key. A grant
/// that was revoked is a typed error from the load itself. The path stays in
/// the daemon's own log; the caller's text carries no path.
pub(crate) fn current_grant(
    state: &AppState,
    fingerprint: &str,
    subject: &str,
) -> anyhow::Result<ryeos_node_runtime::identity::VerifiedAuthorizedKeyGrant> {
    let directory = &state.config.authorized_keys_dir;
    if let Some(grant) = ryeos_node_runtime::identity::load_verified_authorized_key(
        fingerprint,
        directory,
        &state.identity,
    )? {
        return Ok(grant);
    }
    let directory_present = matches!(lillux::PinnedDirectory::open(directory), Ok(Some(_)));
    tracing::warn!(
        subject,
        fingerprint,
        file = %format!("{fingerprint}.toml"),
        directory = %directory.display(),
        directory_present,
        "no current grant for the key"
    );
    if directory_present {
        bail!("no grant file for the {subject} key")
    }
    bail!("no grant file for the {subject} key (the grants directory is absent)")
}

fn admitted_operator_authority_for_named_role(
    state: &AppState,
    operator_principal: &str,
    role: &str,
) -> anyhow::Result<AdmittedOperatorAuthority> {
    let operator_fingerprint = operator_principal
        .strip_prefix("fp:")
        .ok_or_else(|| anyhow::anyhow!("{role} principal is not canonical"))?;
    if let Err(error) = lillux::crypto::Fingerprint::parse(operator_fingerprint) {
        bail!("{role} principal is not canonical: {error}");
    }
    let grant = current_grant(state, operator_fingerprint, role)?;
    let origin_site_id = match grant.principal_class {
        AuthorizedKeyPrincipalClass::LocalClient => {
            require_operator_key(
                state,
                &format!("fp:{operator_fingerprint}"),
                &format!(
                    "the {role} local owner `fp:{operator_fingerprint}` is not the configured operator key or an active operator signer"
                ),
            )?;
            state.threads.site_id().to_owned()
        }
        AuthorizedKeyPrincipalClass::RemotePrincipal => {
            require_operator_key(
                state,
                &format!("fp:{operator_fingerprint}"),
                &format!(
                    "the {role} `fp:{operator_fingerprint}` is no longer the configured operator key or an active operator signer"
                ),
            )?;
            grant.configured_origin_site_id.clone().with_context(|| {
                format!("{role} remote_principal grant has no configured origin site")
            })?
        }
        AuthorizedKeyPrincipalClass::RemoteNode => {
            bail!("{role} grant cannot be remote_node")
        }
    };
    let mut scopes = grant.gate_scopes();
    scopes.sort();
    scopes.dedup();
    let authority = AdmittedOperatorAuthority {
        owner_principal: operator_principal.to_owned(),
        origin_site_id,
        principal_class: grant.principal_class,
        grant_digest: grant.source_file_hash,
        scopes,
    };
    authority.validate()?;
    Ok(authority)
}

/// Revalidate the admitted owner of the already-created dedicated-session root
/// `root_thread_id` before a private worker is attached. The immutable root
/// origin must still agree with the current node-signed operator grant; a
/// principal string alone is never admission evidence. A refusal names the
/// root thread and keeps the typed code of the owner check.
pub fn retained_admitted_operator_authority_digest(
    state: &AppState,
    operator_principal: &str,
    origin_site_id: &str,
    root_thread_id: &str,
) -> anyhow::Result<String> {
    Ok(
        retained_admitted_operator_authority(state, operator_principal, origin_site_id)
            .with_context(|| {
                format!(
                    "dedicated-session root thread `{root_thread_id}`: its owner no longer has exact admitted authority"
                )
            })?
            .grant_digest,
    )
}

/// Resolve the complete exact current target grant for a retained execution
/// owner. This is the sole constructor for placement/capsule grant authority.
pub fn retained_admitted_operator_authority(
    state: &AppState,
    operator_principal: &str,
    origin_site_id: &str,
) -> anyhow::Result<AdmittedOperatorAuthority> {
    let operator_fingerprint = operator_principal
        .strip_prefix("fp:")
        .ok_or_else(|| anyhow::anyhow!("retained operator principal is not canonical"))?;
    if let Err(error) = lillux::crypto::Fingerprint::parse(operator_fingerprint) {
        bail!("retained operator fingerprint is not canonical: {error}");
    }
    let grant = current_grant(state, operator_fingerprint, "retained binding owner")?;
    match grant.principal_class {
        AuthorizedKeyPrincipalClass::LocalClient => {
            require_operator_key(
                state,
                &format!("fp:{operator_fingerprint}"),
                &format!(
                    "the retained local owner `fp:{operator_fingerprint}` is no longer the configured operator key or an active operator signer"
                ),
            )?;
            if origin_site_id != state.threads.site_id() {
                bail!("retained local operator root has a remote origin");
            }
        }
        AuthorizedKeyPrincipalClass::RemotePrincipal => {
            if grant.configured_origin_site_id.as_deref() != Some(origin_site_id) {
                bail!("retained remote operator origin differs from its current grant");
            }
            require_operator_key(
                state,
                &format!("fp:{operator_fingerprint}"),
                &format!(
                    "the retained owner `fp:{operator_fingerprint}` is no longer the configured operator key or an active operator signer"
                ),
            )?;
        }
        AuthorizedKeyPrincipalClass::RemoteNode => {
            bail!("retained operator grant changed to remote_node")
        }
    }
    let mut scopes = grant.gate_scopes();
    scopes.sort();
    scopes.dedup();
    let authority = AdmittedOperatorAuthority {
        owner_principal: operator_principal.to_owned(),
        origin_site_id: origin_site_id.to_owned(),
        principal_class: grant.principal_class,
        grant_digest: grant.source_file_hash,
        scopes,
    };
    authority.validate()?;
    Ok(authority)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_principal_identity_is_derived_without_the_target_local_key() {
        let fingerprint = "a".repeat(64);
        let remote = HandlerContext::new_with_authority(
            format!("fp:{fingerprint}"),
            vec!["ryeos.execute.service.fixture".to_owned()],
            true,
            Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
            Some("site:source".to_owned()),
        );
        assert_eq!(
            remote_principal_fingerprint(&remote).unwrap(),
            fingerprint,
            "target admission must retain the source operator fingerprint"
        );
    }

    #[test]
    fn remote_principal_requires_origin_and_canonical_principal() {
        let invalid = HandlerContext::new_with_authority(
            "fp:not-a-hash".to_owned(),
            vec![],
            true,
            Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
            Some("site:source".to_owned()),
        );
        assert!(remote_principal_fingerprint(&invalid).is_err());
    }

    #[test]
    fn target_grant_covers_only_retained_capability_subsets() {
        let authority = AdmittedOperatorAuthority {
            owner_principal: format!("fp:{}", "a".repeat(64)),
            origin_site_id: "site:source".to_owned(),
            principal_class: AuthorizedKeyPrincipalClass::RemotePrincipal,
            grant_digest: "b".repeat(64),
            scopes: vec![
                "ryeos.execute.service.worker-executions/*".to_owned(),
                "ryeos.fetch.tool.ryeos/file-system/read".to_owned(),
            ],
        };
        authority.validate().unwrap();
        authority
            .require_covers(&[
                "ryeos.execute.service.worker-executions/command".to_owned(),
                "ryeos.fetch.tool.ryeos/file-system/read".to_owned(),
            ])
            .unwrap();
        assert!(
            authority
                .require_covers(&["ryeos.execute.service.vault/read".to_owned()])
                .is_err()
        );
        assert!(
            authority
                .require_covers(&["ryeos.execute.*".to_owned()])
                .is_err(),
            "a narrower target grant cannot inherit a broader wildcard"
        );

        let narrow_pattern = AdmittedOperatorAuthority {
            scopes: vec!["ryeos.get.vault.?".to_owned()],
            ..authority
        };
        assert!(
            narrow_pattern
                .require_covers(&["ryeos.get.vault.*".to_owned()])
                .is_err(),
            "value matching must not substitute for pattern-language containment"
        );
    }
}

#[cfg(test)]
mod key_fingerprint_case_tests {
    use super::*;

    #[test]
    fn an_uppercase_operator_fingerprint_is_refused_while_the_grant_digest_check_stays() {
        let upper = "AB".repeat(32);
        let error = canonical_key_fingerprint(&format!("fp:{upper}"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("operator fingerprint is not canonical"),
            "{error}"
        );
        assert!(error.contains("64 lowercase hex"), "{error}");
        let remote = HandlerContext::new_with_authority(
            format!("fp:{upper}"),
            vec![],
            true,
            Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
            Some("site:source".to_owned()),
        );
        let error = remote_principal_fingerprint(&remote)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("remote operator fingerprint is not canonical"),
            "{error}"
        );
        assert!(error.contains("64 lowercase hex"), "{error}");

        let authority = |owner: String, digest: String| AdmittedOperatorAuthority {
            owner_principal: owner,
            origin_site_id: "site:source".to_owned(),
            principal_class: AuthorizedKeyPrincipalClass::RemotePrincipal,
            grant_digest: digest,
            scopes: Vec::new(),
        };
        authority(format!("fp:{}", "a".repeat(64)), "b".repeat(64))
            .validate()
            .unwrap();
        let error = authority(format!("fp:{upper}"), "b".repeat(64))
            .validate()
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("admitted operator authority is not canonical"),
            "{error}"
        );
        assert!(error.contains("64 lowercase hex"), "{error}");
        // The grant digest keeps its own check, which does not judge letter
        // case: an uppercase digest is accepted as before, a short one is not.
        authority(format!("fp:{}", "a".repeat(64)), upper)
            .validate()
            .unwrap();
        let error = authority(format!("fp:{}", "a".repeat(64)), "b".repeat(63))
            .validate()
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("admitted operator authority is not canonical"),
            "{error}"
        );
    }
}
