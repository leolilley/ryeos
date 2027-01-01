//! Revalidation of durable scheduler delegation testimony.
//!
//! A schedule stores grant generations, not transport signatures or bearer
//! credentials. Every fire reopens the current node-signed grants and proves
//! they are still the exact generations admitted at registration.
//!
//! When that proof fails the error carries a typed
//! [`ScheduledAuthorityRefusal`]; I/O and grant-verification failures stay
//! untyped, because they say nothing about whether authority was withdrawn.

use std::path::Path;

use anyhow::Context as _;
use ryeos_runtime::authorizer::Authorizer;
use ryeos_scheduler_contract::{
    ScheduleExecution, ScheduleExecutionAuthority, ScheduledAuthorityRefusal,
    ScheduledAuthorityRefusalKind,
};

use crate::handler_context::HandlerContext;
use crate::state::AppState;
use ryeos_node_runtime::identity::{
    AuthorizedKeyError, AuthorizedKeyPrincipalClass, FORWARDED_OPERATOR_ATTESTATION_SCOPE,
    NodeIdentity, VerifiedAuthorizedKeyGrant, load_verified_authorized_key,
};

fn refused(kind: ScheduledAuthorityRefusalKind, detail: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(ScheduledAuthorityRefusal::new(kind, detail))
}

/// Read a pinned grant, turning a lapsed or tombstoned grant into the typed
/// refusal the fire records. Other failures stay untyped.
fn load_pinned_grant(
    fingerprint: &str,
    authorized_keys_dir: &Path,
    node_identity: &NodeIdentity,
    what: &str,
    revoked: ScheduledAuthorityRefusalKind,
) -> anyhow::Result<Option<VerifiedAuthorizedKeyGrant>> {
    load_verified_authorized_key(fingerprint, authorized_keys_dir, node_identity).map_err(|error| {
        match error.downcast_ref::<AuthorizedKeyError>() {
            Some(AuthorizedKeyError::Expired { expired_at, .. }) => refused(
                ScheduledAuthorityRefusalKind::GrantExpired,
                format!("the {what} expired at {expired_at}; renew it with `ryeos renew-key`"),
            ),
            Some(AuthorizedKeyError::Ended { ended_at, .. }) => refused(
                ScheduledAuthorityRefusalKind::GrantExpired,
                format!("the {what} ended at {ended_at}; a schedule does not outlive it"),
            ),
            Some(AuthorizedKeyError::Revoked {
                revoked_at, reason, ..
            }) => refused(
                revoked,
                format!("the {what} was revoked at {revoked_at} ({reason})"),
            ),
            _ => error,
        }
    })
}

/// The node facts a schedule's authority is judged against. A value owns
/// them, so a holder that must not retain the whole [`AppState`] (project
/// deployment sessions are owned by an `AppState` extension) can still run
/// the fire-time revalidation.
#[derive(Clone)]
pub struct ScheduleAuthorityParts {
    pub identity: std::sync::Arc<NodeIdentity>,
    pub authorizer: std::sync::Arc<Authorizer>,
    pub authorized_keys_dir: std::path::PathBuf,
    pub app_root: std::path::PathBuf,
    pub site_id: String,
    pub engine: std::sync::Arc<ryeos_engine::engine::Engine>,
    /// The node's running host class enforces what a member's tool needs.
    pub host_enforces_tool_limits: bool,
}

impl ScheduleAuthorityParts {
    pub fn from_state(state: &AppState) -> Self {
        Self {
            identity: std::sync::Arc::clone(&state.identity),
            authorizer: std::sync::Arc::clone(&state.authorizer),
            authorized_keys_dir: state.config.authorized_keys_dir.clone(),
            app_root: state.config.app_root.clone(),
            site_id: state.threads.site_id().to_owned(),
            engine: std::sync::Arc::clone(&state.engine),
            host_enforces_tool_limits: crate::launch_authority::host_enforces_tool_limits(state),
        }
    }
}

pub fn revalidate_scheduled_execution(
    state: &AppState,
    execution: &ScheduleExecution,
) -> anyhow::Result<HandlerContext> {
    revalidate_scheduled_execution_with(&ScheduleAuthorityParts::from_state(state), execution)
}

/// [`revalidate_scheduled_execution`] over [`ScheduleAuthorityParts`].
pub fn revalidate_scheduled_execution_with(
    parts: &ScheduleAuthorityParts,
    execution: &ScheduleExecution,
) -> anyhow::Result<HandlerContext> {
    execution.policy.validate()?;
    match &execution.authority {
        ScheduleExecutionAuthority::Node {
            principal_id,
            effective_origin_site_id,
        } => {
            if principal_id != &parts.identity.principal_id()
                || effective_origin_site_id != &parts.site_id
            {
                return Err(refused(
                    ScheduledAuthorityRefusalKind::NodeAuthorityChanged,
                    "node-owned schedule authority no longer identifies this node",
                ));
            }
            Ok(HandlerContext::new_with_authority(
                principal_id.clone(),
                execution.capabilities.clone(),
                true,
                None,
                None,
            ))
        }
        ScheduleExecutionAuthority::Authenticated {
            principal_id,
            principal_class,
            effective_origin_site_id,
            grant_authority,
            ..
        } => {
            check_authenticated_grants(
                execution,
                &parts.authorized_keys_dir,
                &parts.identity,
                &parts.site_id,
            )?;
            check_pinned_delegation(
                execution,
                &ryeos_engine::roots::RuntimeRoot::new(parts.app_root.clone())
                    .delegation_revocations_dir(),
                &parts.identity,
                lillux::time::unix_secs_now(),
            )?;
            check_live_grant(parts, execution)?;
            check_forwarding_attestation(parts, execution)?;
            Ok(HandlerContext::new_with_grant_authority(
                principal_id.clone(),
                execution.capabilities.clone(),
                *principal_class,
                (principal_class.is_remote()).then(|| effective_origin_site_id.clone()),
                grant_authority.clone(),
            ))
        }
    }
}

/// Judge an authenticated schedule's registrant key by the one check on its
/// live grant (roles read live, issuer chain judged, conditions on the
/// facts the node establishes itself, since no request reaches a fire),
/// for every capability the schedule carries, against the schedule's owner.
pub fn check_live_grant(
    parts: &ScheduleAuthorityParts,
    execution: &ScheduleExecution,
) -> anyhow::Result<()> {
    judge_live_grant(
        parts,
        execution,
        ryeos_runtime::grant_check::Owner::Known(execution.owner.clone()),
    )
}

/// Whether an authenticated schedule's registrant key, by the one check on
/// its live grant, holds every capability the schedule carries at scope any:
/// a fire of it reaches what every owner holds, and what no identity owns. A
/// node-owned schedule's fire reaches only what the node's own key does.
pub fn live_grant_reaches_every_owner(
    parts: &ScheduleAuthorityParts,
    execution: &ScheduleExecution,
) -> bool {
    matches!(
        execution.authority,
        ScheduleExecutionAuthority::Authenticated { .. }
    ) && judge_live_grant(
        parts,
        execution,
        ryeos_runtime::grant_check::Owner::NoneDeclared,
    )
    .is_ok()
}

/// Whether an authenticated schedule's registrant key, by the one check on
/// its live grant, holds `capability` at `owner`. A node-owned schedule has no
/// registrant grant and holds nothing here. The schedule's own capability
/// list is not consulted: the caller names the one capability it asks about.
pub fn live_grant_holds(
    parts: &ScheduleAuthorityParts,
    execution: &ScheduleExecution,
    capability: &str,
    owner: ryeos_runtime::grant_check::Owner,
) -> bool {
    if !matches!(
        execution.authority,
        ScheduleExecutionAuthority::Authenticated { .. }
    ) {
        return false;
    }
    let reader = crate::launch_authority::GrantReader {
        authorized_keys_dir: &parts.authorized_keys_dir,
        node: &parts.identity,
        engine: &parts.engine,
        app_root: &parts.app_root,
        host_enforces_tool_limits: parts.host_enforces_tool_limits,
    };
    crate::launch_authority::judge_launch(
        &reader,
        &crate::launch_authority::LaunchInputs {
            acting_principal: execution.principal_id().to_owned(),
            capabilities: vec![capability.to_owned()],
            owner: Ok(owner),
            request_facts: None,
        },
    )
    .is_ok()
}

/// [`check_live_grant`] at `owner`.
fn judge_live_grant(
    parts: &ScheduleAuthorityParts,
    execution: &ScheduleExecution,
    owner: ryeos_runtime::grant_check::Owner,
) -> anyhow::Result<()> {
    let reader = crate::launch_authority::GrantReader {
        authorized_keys_dir: &parts.authorized_keys_dir,
        node: &parts.identity,
        engine: &parts.engine,
        app_root: &parts.app_root,
        host_enforces_tool_limits: parts.host_enforces_tool_limits,
    };
    crate::launch_authority::judge_launch(
        &reader,
        &crate::launch_authority::LaunchInputs {
            acting_principal: execution.principal_id().to_owned(),
            capabilities: crate::launch_authority::delegated_capabilities(&execution.capabilities),
            owner: Ok(owner),
            request_facts: None,
        },
    )
    .map_err(|refusal| match refusal {
        crate::launch_authority::LaunchRefusal::Refused { code, message } => {
            let kind = if code.starts_with("grant_") || code == "launch_grant_missing" {
                ScheduledAuthorityRefusalKind::GrantRevoked
            } else {
                ScheduledAuthorityRefusalKind::CapabilityNoLongerCovered
            };
            refused(kind, format!("{code}: {message}"))
        }
        crate::launch_authority::LaunchRefusal::Unavailable(reason) => {
            anyhow::anyhow!("launch authority unavailable: {reason}")
        }
    })
}

/// The principal grant and, for a forwarded operator, the source-node grant
/// an authenticated schedule pinned.
pub type PinnedScheduleGrants = (
    VerifiedAuthorizedKeyGrant,
    Option<VerifiedAuthorizedKeyGrant>,
);

/// The current grants an authenticated schedule pinned, when they are still
/// the exact generations admitted at registration. A missing or superseded
/// generation is a typed refusal; a node-owned schedule pins no grant and
/// returns `Ok(None)`.
///
/// This is the generation check alone, without the site and capability
/// checks, so a stopped-node diagnostic can report superseded generations.
pub fn pinned_schedule_grants(
    execution: &ScheduleExecution,
    authorized_keys_dir: &Path,
    node_identity: &NodeIdentity,
) -> anyhow::Result<Option<PinnedScheduleGrants>> {
    let ScheduleExecutionAuthority::Authenticated {
        principal_id,
        principal_class,
        effective_origin_site_id,
        grant_authority,
        ..
    } = &execution.authority
    else {
        return Ok(None);
    };
    grant_authority.validate_for_class(*principal_class)?;
    let fingerprint = principal_id
        .strip_prefix("fp:")
        .context("scheduled principal is not canonical")?;
    let grant = load_pinned_grant(
        fingerprint,
        authorized_keys_dir,
        node_identity,
        &format!("authorized-key grant for {principal_id}"),
        ScheduledAuthorityRefusalKind::GrantRevoked,
    )?
    .ok_or_else(|| {
        refused(
            ScheduledAuthorityRefusalKind::GrantRevoked,
            format!("the authorized-key grant for {principal_id} no longer exists"),
        )
    })?;
    if grant.source_file_hash != grant_authority.principal_grant_hash {
        return Err(refused(
            ScheduledAuthorityRefusalKind::GrantGenerationChanged,
            format!(
                "the grant for {principal_id} is generation {}, not the pinned {}",
                grant.source_file_hash, grant_authority.principal_grant_hash
            ),
        ));
    }
    if grant.principal_class != *principal_class {
        return Err(refused(
            ScheduledAuthorityRefusalKind::ClassOrOriginChanged,
            format!(
                "the grant for {principal_id} is class {:?}, not the pinned {:?}",
                grant.principal_class, principal_class
            ),
        ));
    }
    let Some(forwarding) = &grant_authority.forwarding else {
        return Ok(Some((grant, None)));
    };
    let source = load_pinned_grant(
        &forwarding.source_node_fingerprint,
        authorized_keys_dir,
        node_identity,
        &format!(
            "forwarding node grant fp:{}",
            forwarding.source_node_fingerprint
        ),
        ScheduledAuthorityRefusalKind::ForwardingGrantRevoked,
    )?
    .ok_or_else(|| {
        refused(
            ScheduledAuthorityRefusalKind::ForwardingGrantRevoked,
            format!(
                "the forwarding node grant fp:{} no longer exists",
                forwarding.source_node_fingerprint
            ),
        )
    })?;
    if source.source_file_hash != forwarding.source_node_grant_hash
        || source.principal_class != AuthorizedKeyPrincipalClass::RemoteNode
        || source.configured_origin_site_id.as_deref() != Some(effective_origin_site_id.as_str())
    {
        return Err(refused(
            ScheduledAuthorityRefusalKind::ForwardingGrantChanged,
            format!(
                "the forwarding node grant fp:{} is not the pinned generation, class or origin",
                forwarding.source_node_fingerprint
            ),
        ));
    }
    Ok(Some((grant, Some(source))))
}

/// Prove the principal-signed delegation a forwarded schedule was registered
/// under still admits it: unexpired at `now` and not tombstoned on this node.
/// This node retains only the delegation's digest and end time (the signed
/// delegation itself travels with each request), so those are what is
/// re-checked. A schedule that was not registered under a delegation passes.
pub fn check_pinned_delegation(
    execution: &ScheduleExecution,
    revocations_dir: &Path,
    node_identity: &NodeIdentity,
    now: u64,
) -> anyhow::Result<()> {
    let ScheduleExecutionAuthority::Authenticated {
        grant_authority, ..
    } = &execution.authority
    else {
        return Ok(());
    };
    let Some(forwarding) = &grant_authority.forwarding else {
        return Ok(());
    };
    let (Some(digest), Some(not_after)) = (
        forwarding.delegation_digest.as_deref(),
        forwarding.delegation_not_after,
    ) else {
        return Ok(());
    };
    if ryeos_node_runtime::remote_delegation::is_revoked(revocations_dir, digest, node_identity)? {
        return Err(refused(
            ScheduledAuthorityRefusalKind::DelegationRevoked,
            format!(
                "the delegation {digest} this schedule was registered under was revoked; \
                 sign a new delegation with `ryeos remote delegate` and re-register the schedule"
            ),
        ));
    }
    if now > not_after {
        return Err(refused(
            ScheduledAuthorityRefusalKind::DelegationExpired,
            format!(
                "the delegation {digest} this schedule was registered under expired at unix \
                 time {not_after}; sign a new delegation with `ryeos remote delegate` and \
                 re-register the schedule"
            ),
        ));
    }
    Ok(())
}

/// Prove an authenticated schedule's pinned grants still admit it on this
/// site: the exact generations, class and origin, and every declared
/// capability.
pub fn check_authenticated_grants(
    execution: &ScheduleExecution,
    authorized_keys_dir: &Path,
    node_identity: &NodeIdentity,
    site_id: &str,
) -> anyhow::Result<()> {
    let ScheduleExecutionAuthority::Authenticated {
        principal_class,
        effective_origin_site_id,
        ..
    } = &execution.authority
    else {
        anyhow::bail!("schedule authority is not grant-bound");
    };
    let (grant, _) = pinned_schedule_grants(execution, authorized_keys_dir, node_identity)?
        .context("authenticated schedule pinned no grant")?;
    match principal_class {
        AuthorizedKeyPrincipalClass::LocalClient => {
            if grant.configured_origin_site_id.is_some() || effective_origin_site_id != site_id {
                return Err(refused(
                    ScheduledAuthorityRefusalKind::ClassOrOriginChanged,
                    "scheduled local-client origin authority changed",
                ));
            }
        }
        AuthorizedKeyPrincipalClass::RemoteNode | AuthorizedKeyPrincipalClass::RemotePrincipal => {
            if grant.configured_origin_site_id.as_deref() != Some(effective_origin_site_id.as_str())
            {
                return Err(refused(
                    ScheduledAuthorityRefusalKind::ClassOrOriginChanged,
                    "scheduled remote principal origin authority changed",
                ));
            }
        }
    }
    Ok(())
}

/// Judge the forwarding node's grant a forwarded schedule pinned by the one
/// check on that grant (roles read live, issuer chain judged, conditions on
/// the facts the node establishes itself): it must still hold the
/// forwarded-operator attestation capability at the schedule's owner. A
/// schedule that was not forwarded passes.
pub fn check_forwarding_attestation(
    parts: &ScheduleAuthorityParts,
    execution: &ScheduleExecution,
) -> anyhow::Result<()> {
    let ScheduleExecutionAuthority::Authenticated {
        grant_authority, ..
    } = &execution.authority
    else {
        return Ok(());
    };
    let Some(forwarding) = &grant_authority.forwarding else {
        return Ok(());
    };
    let reader = crate::launch_authority::GrantReader {
        authorized_keys_dir: &parts.authorized_keys_dir,
        node: &parts.identity,
        engine: &parts.engine,
        app_root: &parts.app_root,
        host_enforces_tool_limits: parts.host_enforces_tool_limits,
    };
    crate::launch_authority::judge_launch(
        &reader,
        &crate::launch_authority::LaunchInputs {
            acting_principal: format!("fp:{}", forwarding.source_node_fingerprint),
            capabilities: vec![FORWARDED_OPERATOR_ATTESTATION_SCOPE.to_owned()],
            owner: Ok(ryeos_runtime::grant_check::Owner::Known(
                execution.owner.clone(),
            )),
            request_facts: None,
        },
    )
    .map_err(|refusal| match refusal {
        crate::launch_authority::LaunchRefusal::Refused { code, message } => refused(
            ScheduledAuthorityRefusalKind::ForwardingAttestationNotCovered,
            format!(
                "scheduled forwarding-node grant lost forwarded-operator attestation authority: \
                 {code}: {message}"
            ),
        ),
        crate::launch_authority::LaunchRefusal::Unavailable(reason) => {
            anyhow::anyhow!("launch authority unavailable: {reason}")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_engine::execution_contract::{ExecutionPolicy, ExecutionResponse};
    use ryeos_engine::principal_contract::AuthenticatedGrantAuthority;

    const SITE: &str = "site:schedule-authority-test";
    const CAPABILITY: &str = "ryeos.execute.tool.test/job";

    struct Fixture {
        _root: tempfile::TempDir,
        auth_dir: std::path::PathBuf,
        node: NodeIdentity,
        principal_fp: String,
        principal_key_b64: String,
    }

    impl Fixture {
        fn new() -> Self {
            use base64::Engine as _;
            let root = tempfile::tempdir().unwrap();
            let node = NodeIdentity::create(&root.path().join("node.pem")).unwrap();
            let principal = lillux::crypto::Ed25519SigningKey::from_seed(&[0x42; 32]);
            let verifying_key = principal.public_key();
            Self {
                auth_dir: root.path().join("authorized_keys"),
                _root: root,
                node,
                principal_fp: lillux::signature::compute_fingerprint(&verifying_key),
                principal_key_b64: base64::engine::general_purpose::STANDARD
                    .encode(verifying_key.raw_bytes()),
            }
        }

        fn grant(&self, scopes: &[&str], created_at: &str) {
            let scopes: Vec<String> = scopes.iter().map(|scope| (*scope).to_owned()).collect();
            ryeos_node_runtime::identity::create_authorized_key_toml(
                &self.auth_dir,
                &self.principal_fp,
                &self.principal_key_b64,
                &ryeos_node_runtime::identity::GrantContent::for_tests(
                    "scheduled principal",
                    &scopes,
                ),
                created_at,
                &ryeos_node_runtime::identity::GrantTerms {
                    issued: ryeos_node_runtime::identity::Issuance::for_tests(&format!(
                        "fp:{}",
                        "99".repeat(32)
                    )),
                    ..ryeos_node_runtime::identity::GrantTerms::for_tests()
                },
                self.node.signing_key(),
            )
            .unwrap();
        }

        fn revoke(&self) {
            std::fs::remove_file(self.auth_dir.join(format!("{}.toml", self.principal_fp)))
                .unwrap();
        }

        /// A schedule pinned to the grant generation present now.
        fn pinned_execution(&self) -> ScheduleExecution {
            let grant =
                load_verified_authorized_key(&self.principal_fp, &self.auth_dir, &self.node)
                    .unwrap()
                    .expect("grant to pin");
            ScheduleExecution {
                owner: "pid:v1:0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e"
                    .parse()
                    .unwrap(),
                authority: ScheduleExecutionAuthority::Authenticated {
                    principal_id: format!("fp:{}", self.principal_fp),
                    principal_class: AuthorizedKeyPrincipalClass::LocalClient,
                    effective_origin_site_id: SITE.to_owned(),
                    grant_authority: AuthenticatedGrantAuthority {
                        principal_grant_hash: grant.source_file_hash,
                        forwarding: None,
                    },
                    registration_request_hash: "88".repeat(32),
                },
                capabilities: vec![CAPABILITY.to_owned()],
                policy: ExecutionPolicy::projectless(ExecutionResponse::Accepted),
                limits: None,
                max_fires: None,
                expires_at: None,
                sealed_project: None,
            }
        }

        fn check_on(&self, execution: &ScheduleExecution, site: &str) -> anyhow::Result<()> {
            check_authenticated_grants(execution, &self.auth_dir, &self.node, site)
        }
    }

    fn refusal_kind(result: anyhow::Result<()>) -> ScheduledAuthorityRefusalKind {
        let error = result.expect_err("the check must refuse");
        ScheduledAuthorityRefusal::find(&error)
            .unwrap_or_else(|| panic!("untyped refusal: {error:#}"))
            .kind
    }

    #[test]
    fn current_pinned_grant_is_admitted() {
        let fixture = Fixture::new();
        fixture.grant(&[CAPABILITY], "2026-11-13T00:00:00Z");
        let execution = fixture.pinned_execution();
        fixture.check_on(&execution, SITE).unwrap();
    }

    #[test]
    fn revoked_grant_is_typed_grant_revoked() {
        let fixture = Fixture::new();
        fixture.grant(&[CAPABILITY], "2026-11-13T00:00:00Z");
        let execution = fixture.pinned_execution();
        fixture.revoke();
        let kind = refusal_kind(fixture.check_on(&execution, SITE));
        assert_eq!(kind, ScheduledAuthorityRefusalKind::GrantRevoked);
        assert_eq!(kind.fire_outcome(), "authority_revoked");
    }

    #[test]
    fn rewritten_grant_same_scopes_is_generation_changed() {
        let fixture = Fixture::new();
        fixture.grant(&[CAPABILITY], "2026-11-13T00:00:00Z");
        let execution = fixture.pinned_execution();
        // Same key, same scopes, a later grant: a new generation.
        fixture.revoke();
        fixture.grant(&[CAPABILITY], "2026-11-13T00:05:00Z");
        let kind = refusal_kind(fixture.check_on(&execution, SITE));
        assert_eq!(kind, ScheduledAuthorityRefusalKind::GrantGenerationChanged);
        assert_eq!(kind.fire_outcome(), "authority_changed");
    }

    #[test]
    fn changed_origin_is_typed_class_or_origin_changed() {
        let fixture = Fixture::new();
        fixture.grant(&[CAPABILITY], "2026-11-13T00:00:00Z");
        let execution = fixture.pinned_execution();
        assert_eq!(
            refusal_kind(fixture.check_on(&execution, "site:another-node")),
            ScheduledAuthorityRefusalKind::ClassOrOriginChanged
        );
    }

    /// A fire acts for the key a schedule was sealed with: a sealed
    /// authenticated principal in a route invoker's form names no grant
    /// and is refused before the launch check, never passed as a route.
    #[test]
    fn a_schedule_sealed_for_a_route_invoker_principal_is_refused() {
        let fixture = Fixture::new();
        fixture.grant(&[CAPABILITY], "2026-11-13T00:00:00Z");
        let mut execution = fixture.pinned_execution();
        let ScheduleExecutionAuthority::Authenticated { principal_id, .. } =
            &mut execution.authority
        else {
            unreachable!("the fixture pins an authenticated schedule");
        };
        *principal_id = "route:anonymous".to_owned();
        let error = fixture
            .check_on(&execution, SITE)
            .expect_err("a route-form scheduled principal is refused");
        assert!(format!("{error:#}").contains("not canonical"), "{error:#}");
    }

    #[test]
    fn node_owned_schedule_pins_no_grant() {
        let fixture = Fixture::new();
        fixture.grant(&[CAPABILITY], "2026-11-13T00:00:00Z");
        let mut execution = fixture.pinned_execution();
        execution.authority = ScheduleExecutionAuthority::Node {
            principal_id: format!("fp:{}", fixture.node.fingerprint()),
            effective_origin_site_id: SITE.to_owned(),
        };
        assert!(
            pinned_schedule_grants(&execution, &fixture.auth_dir, &fixture.node)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn expired_grant_is_typed_grant_expired_with_its_own_outcome() {
        let fixture = Fixture::new();
        fixture.grant(&[CAPABILITY], "2026-11-13T00:00:00Z");
        let execution = fixture.pinned_execution();
        // Re-sign the same key's grant as already lapsed.
        fixture.revoke();
        ryeos_node_runtime::identity::create_authorized_key_toml(
            &fixture.auth_dir,
            &fixture.principal_fp,
            &fixture.principal_key_b64,
            &ryeos_node_runtime::identity::GrantContent::for_tests(
                "scheduled principal",
                &[CAPABILITY.to_owned()],
            ),
            "2026-11-13T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms {
                expires_at: ryeos_node_runtime::identity::GrantExpiry::At(1_000),
                authorized_by: ryeos_node_runtime::identity::AuthorizedBy::principal_request(
                    &format!("fp:{}", "99".repeat(32)),
                    None,
                ),
                issued: ryeos_node_runtime::identity::Issuance::passed_on(
                    ryeos_node_runtime::grant_body::test_identity(),
                    &format!("fp:{}", "99".repeat(32)),
                ),
            },
            fixture.node.signing_key(),
        )
        .unwrap();
        let kind = refusal_kind(fixture.check_on(&execution, SITE));
        assert_eq!(kind, ScheduledAuthorityRefusalKind::GrantExpired);
        assert_eq!(kind.fire_outcome(), "authority_expired");
    }

    #[test]
    fn a_grant_past_its_recorded_end_pauses_the_schedule_with_the_expired_outcome() {
        let fixture = Fixture::new();
        fixture.grant(&[CAPABILITY], "2026-11-13T00:00:00Z");
        let execution = fixture.pinned_execution();
        ryeos_node_runtime::identity::end_authorized_key_toml(
            &fixture.auth_dir,
            &fixture.principal_fp,
            Some(1_000),
            &ryeos_node_runtime::identity::AuthorizedBy::principal_request(
                &format!("fp:{}", "99".repeat(32)),
                None,
            ),
            &fixture.node,
            |_| Ok(()),
        )
        .unwrap();
        let kind = refusal_kind(fixture.check_on(&execution, SITE));
        assert_eq!(kind, ScheduledAuthorityRefusalKind::GrantExpired);
        assert_eq!(kind.fire_outcome(), "authority_expired");
    }

    #[test]
    fn tombstoned_grant_file_is_typed_grant_revoked() {
        let fixture = Fixture::new();
        fixture.grant(&[CAPABILITY], "2026-11-13T00:00:00Z");
        let execution = fixture.pinned_execution();
        let saved = std::fs::read(
            fixture
                .auth_dir
                .join(format!("{}.toml", fixture.principal_fp)),
        )
        .unwrap();
        ryeos_node_runtime::identity::revoke_authorized_key(
            &fixture.auth_dir,
            &fixture.principal_fp,
            "stolen",
            &format!("fp:{}", "99".repeat(32)),
            &fixture.node,
        )
        .unwrap();
        // The pinned generation is put back: the tombstone still refuses it.
        std::fs::write(
            fixture
                .auth_dir
                .join(format!("{}.toml", fixture.principal_fp)),
            saved,
        )
        .unwrap();
        let kind = refusal_kind(fixture.check_on(&execution, SITE));
        assert_eq!(kind, ScheduledAuthorityRefusalKind::GrantRevoked);
    }

    fn delegated_execution(fixture: &Fixture, digest: &str, not_after: u64) -> ScheduleExecution {
        let mut execution = fixture.pinned_execution();
        if let ScheduleExecutionAuthority::Authenticated {
            principal_class,
            grant_authority,
            ..
        } = &mut execution.authority
        {
            *principal_class = AuthorizedKeyPrincipalClass::RemotePrincipal;
            grant_authority.forwarding = Some(
                ryeos_engine::principal_contract::ForwardingAuthorityEvidence {
                    source_node_fingerprint: "66".repeat(32),
                    source_node_grant_hash: "77".repeat(32),
                    delegation_digest: Some(digest.to_owned()),
                    delegation_not_after: Some(not_after),
                },
            );
        }
        execution
    }

    #[test]
    fn delegation_pin_is_admitted_until_expired_or_tombstoned() {
        let fixture = Fixture::new();
        fixture.grant(&[CAPABILITY], "2026-11-13T00:00:00Z");
        let digest = "ab".repeat(32);
        let revocations = fixture._root.path().join("revocations");
        let execution = delegated_execution(&fixture, &digest, 2_000);

        check_pinned_delegation(&execution, &revocations, &fixture.node, 1_000).unwrap();
        let kind = refusal_kind(check_pinned_delegation(
            &execution,
            &revocations,
            &fixture.node,
            2_001,
        ));
        assert_eq!(kind, ScheduledAuthorityRefusalKind::DelegationExpired);
        assert_eq!(kind.fire_outcome(), "authority_expired");

        ryeos_node_runtime::remote_delegation::write_tombstone(
            &revocations,
            &digest,
            &format!("fp:{}", fixture.principal_fp),
            &format!("fp:{}", fixture.principal_fp),
            None,
            None,
            &fixture.node,
            1_500,
        )
        .unwrap();
        let kind = refusal_kind(check_pinned_delegation(
            &execution,
            &revocations,
            &fixture.node,
            1_600,
        ));
        assert_eq!(kind, ScheduledAuthorityRefusalKind::DelegationRevoked);
        assert_eq!(kind.fire_outcome(), "authority_revoked");
    }

    #[test]
    fn a_schedule_without_a_delegation_pin_passes_the_delegation_check() {
        let fixture = Fixture::new();
        fixture.grant(&[CAPABILITY], "2026-11-13T00:00:00Z");
        let execution = fixture.pinned_execution();
        check_pinned_delegation(
            &execution,
            &fixture._root.path().join("revocations"),
            &fixture.node,
            u64::MAX,
        )
        .unwrap();
    }
}
