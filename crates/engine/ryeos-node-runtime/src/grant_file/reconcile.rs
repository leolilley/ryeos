use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::grant_body::GrantContent;
use crate::identity::*;

use super::*;

/// The grant a reconcile would publish, worked out under the pinned
/// directory's lock: the signed bytes, the incumbent's digest it replaces
/// (none for a new grant), the scopes it drops and the class transition.
pub struct AuthorizedKeyReconcilePlan {
    pub signed: Vec<u8>,
    pub expected_hash: Option<String>,
    pub dropped: Vec<String>,
    pub transition: AuthorizedKeyTransition,
}

/// Work out one client or node grant reconcile without publishing it, for
/// a writer that publishes the bytes itself (the act applier).
#[allow(clippy::too_many_arguments)]
pub fn plan_authorized_key_reconcile_for_subject(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    requested: &GrantContent,
    created_at: &str,
    terms: &GrantTerms,
    node_identity: &NodeIdentity,
    wildcard: WildcardPolicy,
    merge: bool,
    subject: AuthorizedKeySubject<'_>,
    allow_semantic_conversion: bool,
) -> Result<AuthorizedKeyReconcilePlan> {
    let directory = lillux::PinnedDirectory::open_or_create(auth_dir)?;
    let _lock = directory.lock_exclusive()?;
    plan_authorized_key_reconcile_locked(
        &directory,
        auth_dir,
        fingerprint,
        public_key_b64,
        requested,
        created_at,
        terms,
        node_identity,
        wildcard,
        merge,
        subject,
        allow_semantic_conversion,
    )
}

/// [`plan_authorized_key_reconcile_for_subject`] with `directory`'s
/// exclusive lock already held by the caller, so a caller that publishes
/// the plan does so under the same lock the incumbent was read under.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_authorized_key_reconcile_locked(
    directory: &lillux::PinnedDirectory,
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    requested: &GrantContent,
    created_at: &str,
    terms: &GrantTerms,
    node_identity: &NodeIdentity,
    wildcard: WildcardPolicy,
    merge: bool,
    subject: AuthorizedKeySubject<'_>,
    allow_semantic_conversion: bool,
) -> Result<AuthorizedKeyReconcilePlan> {
    let requested_origin_site_id = match subject {
        AuthorizedKeySubject::LocalClient => None,
        AuthorizedKeySubject::RemoteNode { origin_site_id } => Some(origin_site_id),
        AuthorizedKeySubject::RemotePrincipal { origin_site_id } => Some(origin_site_id),
    };
    if let Some(origin_site_id) = requested_origin_site_id {
        validate_canonical_site_id(origin_site_id)
            .context("remote authorized-key origin_site_id is not canonical")?;
        if wildcard != WildcardPolicy::Reject {
            bail!("remote grants require exact, non-wildcard scopes");
        }
    }
    directory.ensure_path_binding()?;
    let existing = load_verified_authorized_key_from_directory(
        fingerprint,
        auth_dir,
        directory,
        node_identity,
    )?;
    let requested_class = match subject {
        AuthorizedKeySubject::LocalClient => AuthorizedKeyPrincipalClass::LocalClient,
        AuthorizedKeySubject::RemoteNode { .. } => AuthorizedKeyPrincipalClass::RemoteNode,
        AuthorizedKeySubject::RemotePrincipal { .. } => {
            AuthorizedKeyPrincipalClass::RemotePrincipal
        }
    };
    if merge
        && let Some(existing) = existing.as_ref()
        && (existing.principal_class != requested_class
            || existing.configured_origin_site_id.as_deref() != requested_origin_site_id)
    {
        bail!(
            "cannot merge scopes while changing authorized-key principal class or origin site; rerun without --merge-scopes as an explicit stopped-daemon conversion"
        );
    }
    if let Some(existing) = existing.as_ref()
        && (existing.principal_class != requested_class
            || existing.configured_origin_site_id.as_deref() != requested_origin_site_id)
        && !allow_semantic_conversion
    {
        bail!(
            "authorized-key principal class or origin change requires explicit offline semantic-conversion authorization"
        );
    }
    let existing_capabilities = existing
        .as_ref()
        .map(|grant| grant.content.capabilities.as_slice())
        .unwrap_or(&[]);
    let mut final_content = requested.clone();
    if merge && let Some(existing) = existing.as_ref() {
        final_content.capabilities = existing.content.capabilities.clone();
        for capability in &requested.capabilities {
            if !final_content.capabilities.contains(capability) {
                final_content.capabilities.push(capability.clone());
            }
        }
        final_content.roles = existing.content.roles.clone();
        for role in &requested.roles {
            if !final_content.roles.contains(role) {
                final_content.roles.push(role.clone());
            }
        }
    }
    let dropped = existing_capabilities
        .iter()
        .filter(|capability| !final_content.capabilities.contains(capability))
        .map(|capability| capability.name.clone())
        .collect();
    let transition = AuthorizedKeyTransition {
        previous_principal_class: existing.as_ref().map(|grant| grant.principal_class),
        previous_origin_site_id: existing
            .as_ref()
            .and_then(|grant| grant.configured_origin_site_id.clone()),
        principal_class: requested_class,
        origin_site_id: requested_origin_site_id.map(str::to_owned),
    };
    let signed = render_authorized_key_toml_for_subject(
        fingerprint,
        public_key_b64,
        &final_content,
        created_at,
        terms,
        node_identity.signing_key(),
        wildcard,
        subject,
    )?;
    Ok(AuthorizedKeyReconcilePlan {
        signed: signed.into_bytes(),
        expected_hash: existing.map(|grant| grant.source_file_hash),
        dropped,
        transition,
    })
}

/// Reconcile and publish one client or node grant under a single pinned
/// directory lock. The requested subject is explicit so scope maintenance can
/// never accidentally convert a remote node into an operator (or vice versa).
/// Remote grants never accept wildcard scopes. The verified incumbent is the exact
/// compare-and-swap input, so concurrent merge operations cannot silently
/// lose scopes.
pub fn reconcile_authorized_key_toml_scopes_for_subject(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    requested: &GrantContent,
    created_at: &str,
    terms: &GrantTerms,
    node_identity: &NodeIdentity,
    wildcard: WildcardPolicy,
    merge: bool,
    subject: AuthorizedKeySubject<'_>,
    allow_semantic_conversion: bool,
) -> Result<(std::path::PathBuf, Vec<String>, AuthorizedKeyTransition)> {
    // The incumbent is read and the grant published under one lock, so a
    // concurrent merge waits for this one and then merges over it.
    let directory = lillux::PinnedDirectory::open_or_create(auth_dir)?;
    let _lock = directory.lock_exclusive()?;
    let plan = plan_authorized_key_reconcile_locked(
        &directory,
        auth_dir,
        fingerprint,
        public_key_b64,
        requested,
        created_at,
        terms,
        node_identity,
        wildcard,
        merge,
        subject,
        allow_semantic_conversion,
    )?;
    directory.ensure_path_binding()?;
    publish_authorized_key_bytes(
        &directory,
        fingerprint,
        &plan.signed,
        Some(plan.expected_hash.as_deref()),
    )?;
    Ok((
        auth_dir.join(format!("{fingerprint}.toml")),
        plan.dropped,
        plan.transition,
    ))
}

/// Convenience for callers whose contract selects only a local client or a
/// remote operator. Callers that can maintain a `remote_node` subject use
/// [`reconcile_authorized_key_toml_scopes_for_subject`] explicitly.
pub fn reconcile_authorized_key_toml_scopes(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    requested: &GrantContent,
    created_at: &str,
    terms: &GrantTerms,
    node_identity: &NodeIdentity,
    wildcard: WildcardPolicy,
    merge: bool,
    remote_principal_origin_site_id: Option<&str>,
    allow_semantic_conversion: bool,
) -> Result<(std::path::PathBuf, Vec<String>, AuthorizedKeyTransition)> {
    let subject = match remote_principal_origin_site_id {
        Some(origin_site_id) => AuthorizedKeySubject::RemotePrincipal { origin_site_id },
        None => AuthorizedKeySubject::LocalClient,
    };
    reconcile_authorized_key_toml_scopes_for_subject(
        auth_dir,
        fingerprint,
        public_key_b64,
        requested,
        created_at,
        terms,
        node_identity,
        wildcard,
        merge,
        subject,
        allow_semantic_conversion,
    )
}
