//! Durable schedule execution testimony; live grant revalidation stays App-owned.

use anyhow::{Context, Result};
use ryeos_engine::execution_contract::{
    ExecutionOwnership, ExecutionPolicy, ExecutionRecovery, ExecutionResponse, ExecutionTarget,
    ProjectExecutionPolicy,
};
use ryeos_engine::principal_contract::{AuthenticatedGrantAuthority, AuthorizedKeyPrincipalClass};
use ryeos_engine::scheduled_fire_context::ScheduleFireLimits;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The largest `max_fires` a schedule may declare. Counting boundaries for a
/// cron expression walks them from registration, so the bound keeps every
/// planning pass to the same iteration cap the cron planner already uses.
pub const SCHEDULE_MAX_FIRES_LIMIT: u32 = 10_000;

/// The one current `spec_version` of a signed schedule source. Version 3
/// added the owner identity to the sealed execution; a source of any other
/// version is refused.
pub const SCHEDULE_SPEC_VERSION: u32 = 3;

/// Admitted execution authority for a schedule, and the bounds its owner put
/// on that authority. The bounds are optional; an absent bound is no bound,
/// and omits the key so specs signed before the bounds existed keep their
/// exact shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleExecution {
    pub authority: ScheduleExecutionAuthority,
    /// The identity that owns the schedule: the one the registering key acted
    /// for when the node sealed it. Owner checks compare this; `authority`
    /// names the key whose standing each fire is judged by.
    pub owner: ryeos_state::principal_id::PrincipalId,
    pub capabilities: Vec<String>,
    pub policy: ExecutionPolicy,
    /// Per-fire ceiling, clamped into each fire under the item and node caps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<ScheduleFireLimits>,
    /// Lifetime bound: the schedule admits at most this many boundaries,
    /// counted from registration whether each one ran or was skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fires: Option<u32>,
    /// Lifetime bound: no boundary at or after this RFC 3339 instant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// The project identity a schedule pinned to a snapshot was registered
    /// under, sealed by the node at registration and only when that snapshot
    /// was then the registrant's current head for the name it declares. Each
    /// fire uses it in place of judging the head again; the registrant's
    /// authority is still judged live at every fire. Never taken from a
    /// request or an authored schedule file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_project: Option<ryeos_state::project_identity::ProjectIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScheduleExecutionAuthority {
    Node {
        principal_id: String,
        effective_origin_site_id: String,
    },
    Authenticated {
        principal_id: String,
        principal_class: AuthorizedKeyPrincipalClass,
        effective_origin_site_id: String,
        grant_authority: AuthenticatedGrantAuthority,
        /// Canonical digest of the typed schedule-registration request. This
        /// is semantic request identity, not the ingress nonce or signature.
        registration_request_hash: String,
    },
}

/// Which node a schedule runs on and who owns it there, for a schedules read.
/// Both come from the signed execution authority, never from a live lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScheduleNode {
    /// The origin site the schedule's authority was sealed for (`site:local`
    /// on a single node).
    pub site_id: String,
    /// True for a schedule the node itself owns, false for one a person owns.
    pub owned_by_node: bool,
}

impl ScheduleExecutionAuthority {
    pub fn node(&self) -> ScheduleNode {
        ScheduleNode {
            site_id: self.origin_site_id().to_owned(),
            owned_by_node: matches!(self, Self::Node { .. }),
        }
    }

    pub fn principal_id(&self) -> &str {
        match self {
            Self::Node { principal_id, .. } | Self::Authenticated { principal_id, .. } => {
                principal_id
            }
        }
    }

    pub fn origin_site_id(&self) -> &str {
        match self {
            Self::Node {
                effective_origin_site_id,
                ..
            }
            | Self::Authenticated {
                effective_origin_site_id,
                ..
            } => effective_origin_site_id,
        }
    }
}

impl ScheduleExecution {
    pub fn principal_id(&self) -> &str {
        self.authority.principal_id()
    }
}

fn require_non_empty(value: &str, field: &str) -> Result<()> {
    if value.trim().is_empty() {
        anyhow::bail!("schedule {field} must be non-empty");
    }
    Ok(())
}

pub fn validate_schedule_ref_bindings(ref_bindings: &BTreeMap<String, String>) -> Result<()> {
    if ref_bindings.len() > 32 {
        anyhow::bail!("schedule ref_bindings exceeds the limit of 32");
    }
    for (name, raw_ref) in ref_bindings {
        let mut segments = name.split('_');
        let valid_name = !name.is_empty()
            && name.len() <= 64
            && segments.next().is_some_and(|segment| {
                segment
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_lowercase)
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            })
            && segments.all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            });
        if !valid_name {
            anyhow::bail!(
                "schedule ref binding names must be lower snake case and at most 64 bytes"
            );
        }
        if raw_ref.len() > 2_048 {
            anyhow::bail!("schedule ref binding '{name}' exceeds 2048 UTF-8 bytes");
        }
        let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(raw_ref)
            .with_context(|| format!("schedule ref binding '{name}' is not a canonical ref"))?;
        if canonical.to_string() != *raw_ref {
            anyhow::bail!("schedule ref binding '{name}' is not in canonical form");
        }
    }
    Ok(())
}

/// Validate a schedule's optional per-fire ceiling and lifetime bounds. The
/// register request, project declarations and the signed spec share this one
/// check.
pub fn validate_schedule_bounds(
    limits: Option<&ScheduleFireLimits>,
    max_fires: Option<u32>,
    expires_at: Option<&str>,
) -> Result<()> {
    if let Some(limits) = limits {
        limits.validate()?;
    }
    if let Some(max_fires) = max_fires
        && !(1..=SCHEDULE_MAX_FIRES_LIMIT).contains(&max_fires)
    {
        anyhow::bail!(
            "schedule max_fires must be between 1 and {SCHEDULE_MAX_FIRES_LIMIT}, got {max_fires}"
        );
    }
    if let Some(expires_at) = expires_at
        && crate::parse_iso_ts(expires_at).is_none()
    {
        anyhow::bail!("schedule expires_at must be an RFC 3339 timestamp, got {expires_at:?}");
    }
    Ok(())
}

impl ScheduleExecution {
    /// The `expires_at` bound in milliseconds since the epoch.
    pub fn expires_at_ms(&self) -> Option<i64> {
        self.expires_at.as_deref().and_then(crate::parse_iso_ts)
    }
}

pub fn validate_schedule_execution(execution: &ScheduleExecution) -> Result<()> {
    execution.policy.validate()?;
    validate_schedule_bounds(
        execution.limits.as_ref(),
        execution.max_fires,
        execution.expires_at.as_deref(),
    )?;
    if execution.policy.ownership != ExecutionOwnership::DaemonOwned
        || execution.policy.recovery != ExecutionRecovery::RestartRecoverable
        || execution.policy.response != ExecutionResponse::Accepted
        || execution.policy.target != ExecutionTarget::Here
    {
        anyhow::bail!(
            "scheduled execution must be daemon-owned, restart-recoverable, accepted, and targeted here"
        );
    }
    // Scheduling does not redefine the ordinary live-versus-pinned policy
    // distinction. A signed `live_direct` policy deliberately follows the
    // named live path; current-head and explicit-snapshot policies retain one
    // immutable authority for the fire. Capture-live remains an interactive
    // admission operation: a recurring schedule must either follow live bytes
    // explicitly or point at already-durable project state.
    if matches!(
        &execution.policy.project,
        ProjectExecutionPolicy::Pinned {
            source: ryeos_engine::execution_contract::PinnedSource::CaptureLive { .. },
            ..
        }
    ) {
        anyhow::bail!(
            "scheduled execution cannot use capture_live; select explicit live_direct, current_head, or a snapshot"
        );
    }
    if execution.capabilities.is_empty() {
        anyhow::bail!("schedule execution.capabilities must not be empty");
    }
    let mut previous: Option<&str> = None;
    for capability in &execution.capabilities {
        require_non_empty(capability, "execution.capabilities entry")?;
        if previous.is_some_and(|value| value >= capability.as_str()) {
            anyhow::bail!("schedule execution.capabilities must be sorted and unique");
        }
        previous = Some(capability);
    }
    ryeos_engine::principal_contract::validate_canonical_site_id(
        execution.authority.origin_site_id(),
    )?;
    match &execution.authority {
        ScheduleExecutionAuthority::Node { principal_id, .. } => {
            validate_principal_id(principal_id)?;
        }
        ScheduleExecutionAuthority::Authenticated {
            principal_id,
            principal_class,
            effective_origin_site_id,
            grant_authority,
            registration_request_hash,
        } => {
            validate_principal_id(principal_id)?;
            grant_authority.validate_for_class(*principal_class)?;
            for (label, hash) in [
                (
                    "principal grant",
                    grant_authority.principal_grant_hash.as_str(),
                ),
                ("registering request", registration_request_hash.as_str()),
            ] {
                validate_lower_hash(label, hash)?;
            }
            match principal_class {
                AuthorizedKeyPrincipalClass::LocalClient => {
                    if grant_authority.forwarding.is_some() {
                        anyhow::bail!(
                            "local-client schedule authority cannot carry forwarding evidence"
                        );
                    }
                }
                AuthorizedKeyPrincipalClass::RemoteNode => {
                    if grant_authority.forwarding.is_some() {
                        anyhow::bail!(
                            "remote-node schedule authority cannot carry forwarding evidence"
                        );
                    }
                }
                AuthorizedKeyPrincipalClass::RemotePrincipal => {
                    let forwarding = grant_authority.forwarding.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "remote-principal schedule authority requires forwarding evidence"
                        )
                    })?;
                    validate_principal_id(&format!("fp:{}", forwarding.source_node_fingerprint))?;
                    validate_lower_hash("source-node grant", &forwarding.source_node_grant_hash)?;
                }
            }
            if matches!(principal_class, AuthorizedKeyPrincipalClass::LocalClient)
                && effective_origin_site_id.is_empty()
            {
                anyhow::bail!("local-client schedule authority has no target site identity");
            }
        }
    }
    Ok(())
}

fn validate_principal_id(value: &str) -> Result<()> {
    let fingerprint = value
        .strip_prefix("fp:")
        .ok_or_else(|| anyhow::anyhow!("schedule principal_id must begin with `fp:`"))?;
    validate_lower_hash("principal fingerprint", fingerprint)
}

fn validate_lower_hash(label: &str, value: &str) -> Result<()> {
    if value.len() != 64
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
        || value.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        anyhow::bail!("schedule {label} must be lowercase SHA-256 hex");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn execution(policy: ExecutionPolicy) -> ScheduleExecution {
        ScheduleExecution {
            owner: "pid:v1:0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e"
                .parse()
                .unwrap(),
            authority: ScheduleExecutionAuthority::Node {
                principal_id: format!("fp:{}", "33".repeat(32)),
                effective_origin_site_id: "site:test".into(),
            },
            capabilities: vec!["ryeos.execute.directive.test/job".into()],
            policy,
            limits: None,
            max_fires: None,
            expires_at: None,
            sealed_project: None,
        }
    }

    #[test]
    fn a_sealed_project_round_trips_as_its_identity() {
        let mut value = execution(ExecutionPolicy::local_live(ExecutionResponse::Accepted));
        let identity: ryeos_state::project_identity::ProjectIdentity =
            format!("pid:v1:{}/alpha", "a".repeat(64)).parse().unwrap();
        value.sealed_project = Some(identity.clone());
        let wire = serde_json::to_value(&value).unwrap();
        assert_eq!(
            wire.get("sealed_project")
                .and_then(serde_json::Value::as_str),
            Some(identity.to_string().as_str())
        );
        let decoded: ScheduleExecution = serde_json::from_value(wire).unwrap();
        assert_eq!(decoded.sealed_project, Some(identity));
    }

    #[test]
    fn absent_bounds_keep_the_signed_wire_shape() {
        let value = execution(ExecutionPolicy::local_live(ExecutionResponse::Accepted));
        let wire = serde_json::to_value(&value).unwrap();
        for key in ["limits", "max_fires", "expires_at", "sealed_project"] {
            assert!(wire.get(key).is_none(), "{key} must be omitted when absent");
        }
        let decoded: ScheduleExecution = serde_json::from_value(wire).unwrap();
        assert!(decoded.limits.is_none() && decoded.max_fires.is_none());
    }

    #[test]
    fn bounds_refuse_zero_out_of_range_and_unparseable_values() {
        let mut value = execution(ExecutionPolicy::local_live(ExecutionResponse::Accepted));
        value.max_fires = Some(3);
        value.expires_at = Some("2030-01-01T00:00:00Z".into());
        value.limits = Some(ScheduleFireLimits {
            turns: Some(4),
            ..ScheduleFireLimits::default()
        });
        validate_schedule_execution(&value).unwrap();
        assert_eq!(
            value.expires_at_ms(),
            crate::parse_iso_ts("2030-01-01T00:00:00Z")
        );

        for max_fires in [0, SCHEDULE_MAX_FIRES_LIMIT + 1] {
            let mut invalid = value.clone();
            invalid.max_fires = Some(max_fires);
            assert!(
                validate_schedule_execution(&invalid).is_err(),
                "{max_fires}"
            );
        }
        let mut invalid = value.clone();
        invalid.expires_at = Some("next tuesday".into());
        assert!(validate_schedule_execution(&invalid).is_err());
        let mut invalid = value;
        invalid.limits = Some(ScheduleFireLimits {
            turns: Some(0),
            ..ScheduleFireLimits::default()
        });
        assert!(validate_schedule_execution(&invalid).is_err());
    }

    #[test]
    fn scheduled_execution_preserves_explicit_live_direct_lane() {
        let value = execution(ExecutionPolicy::local_live(ExecutionResponse::Accepted));
        validate_schedule_execution(&value).unwrap();
        assert!(matches!(
            value.policy.project,
            ProjectExecutionPolicy::LiveDirect { .. }
        ));
    }

    #[test]
    fn scheduled_execution_preserves_explicit_pinned_lane() {
        let value = execution(ExecutionPolicy::local_pinned_current_head(
            ExecutionResponse::Accepted,
            ryeos_state::project_identity::PushedProject::test_named("demo"),
        ));
        validate_schedule_execution(&value).unwrap();
        assert!(matches!(
            value.policy.project,
            ProjectExecutionPolicy::Pinned {
                source: ryeos_engine::execution_contract::PinnedSource::CurrentHead { .. },
                ..
            }
        ));
    }

    #[test]
    fn scheduled_execution_rejects_interactive_capture_live_lane() {
        let value = execution(ExecutionPolicy::local_pinned_capture(
            ExecutionResponse::Accepted,
        ));
        let error = validate_schedule_execution(&value).unwrap_err();
        assert!(format!("{error:#}").contains("cannot use capture_live"));
    }

    #[test]
    fn scheduled_execution_rejects_duplicate_capabilities_and_noncanonical_principal() {
        let mut value = execution(ExecutionPolicy::local_live(ExecutionResponse::Accepted));
        value.capabilities.push(value.capabilities[0].clone());
        assert!(validate_schedule_execution(&value).is_err());
        value.capabilities.pop();
        value.authority = ScheduleExecutionAuthority::Node {
            principal_id: format!("fp:{}", "AA".repeat(32)),
            effective_origin_site_id: "site:test".into(),
        };
        assert!(validate_schedule_execution(&value).is_err());
    }

    #[test]
    fn ref_bindings_refuse_invalid_names_and_oversized_refs() {
        let mut bindings = BTreeMap::new();
        bindings.insert("Invalid".into(), "directive:test/job".into());
        assert!(validate_schedule_ref_bindings(&bindings).is_err());
        bindings.clear();
        bindings.insert("valid_name".into(), "x".repeat(2049));
        assert!(validate_schedule_ref_bindings(&bindings).is_err());
    }

    fn authenticated_execution(class: AuthorizedKeyPrincipalClass) -> ScheduleExecution {
        let mut value = execution(ExecutionPolicy::local_live(ExecutionResponse::Accepted));
        value.authority = ScheduleExecutionAuthority::Authenticated {
            principal_id: format!("fp:{}", "44".repeat(32)),
            principal_class: class,
            effective_origin_site_id: "site:test".into(),
            grant_authority: AuthenticatedGrantAuthority {
                principal_grant_hash: "55".repeat(32),
                forwarding: matches!(class, AuthorizedKeyPrincipalClass::RemotePrincipal).then(
                    || ryeos_engine::principal_contract::ForwardingAuthorityEvidence {
                        source_node_fingerprint: "66".repeat(32),
                        source_node_grant_hash: "77".repeat(32),
                        delegation_digest: None,
                        delegation_not_after: None,
                    },
                ),
            },
            registration_request_hash: "88".repeat(32),
        };
        value
    }

    #[test]
    fn execution_wire_keeps_tagged_authority_and_refuses_unknown_fields() {
        let value = authenticated_execution(AuthorizedKeyPrincipalClass::RemotePrincipal);
        let wire = serde_json::to_value(&value).unwrap();
        assert_eq!(
            wire["authority"],
            serde_json::json!({
                "kind": "authenticated",
                "principal_id": format!("fp:{}", "44".repeat(32)),
                "principal_class": "remote_principal",
                "effective_origin_site_id": "site:test",
                "grant_authority": {
                    "principal_grant_hash": "55".repeat(32),
                    "forwarding": {
                        "source_node_fingerprint": "66".repeat(32),
                        "source_node_grant_hash": "77".repeat(32),
                    },
                },
                "registration_request_hash": "88".repeat(32),
            })
        );
        let decoded: ScheduleExecution = serde_json::from_value(wire.clone()).unwrap();
        validate_schedule_execution(&decoded).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), wire);
        let mut extra_outer = wire.clone();
        extra_outer["authenticated"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ScheduleExecution>(extra_outer).is_err());
        let mut extra_authority = wire.clone();
        extra_authority["authority"]["authorized"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ScheduleExecution>(extra_authority).is_err());
        let mut missing_tag = wire;
        missing_tag["authority"]
            .as_object_mut()
            .unwrap()
            .remove("kind");
        assert!(serde_json::from_value::<ScheduleExecution>(missing_tag).is_err());
    }

    #[test]
    fn a_sealed_execution_names_its_owner_identity_and_one_without_is_refused() {
        let value = authenticated_execution(AuthorizedKeyPrincipalClass::LocalClient);
        let wire = serde_json::to_value(&value).unwrap();
        assert_eq!(wire["owner"], serde_json::json!(value.owner.as_text()));
        let mut ownerless = wire.clone();
        ownerless.as_object_mut().unwrap().remove("owner");
        assert!(serde_json::from_value::<ScheduleExecution>(ownerless).is_err());
        let mut key_owner = wire;
        key_owner["owner"] = serde_json::json!(format!("fp:{}", "44".repeat(32)));
        assert!(serde_json::from_value::<ScheduleExecution>(key_owner).is_err());
    }

    #[test]
    fn authenticated_classes_require_their_exact_forwarding_shape() {
        for class in [
            AuthorizedKeyPrincipalClass::LocalClient,
            AuthorizedKeyPrincipalClass::RemoteNode,
            AuthorizedKeyPrincipalClass::RemotePrincipal,
        ] {
            let mut value = authenticated_execution(class);
            validate_schedule_execution(&value).unwrap();
            let ScheduleExecutionAuthority::Authenticated {
                grant_authority, ..
            } = &mut value.authority
            else {
                unreachable!();
            };
            grant_authority.forwarding = if class == AuthorizedKeyPrincipalClass::RemotePrincipal {
                None
            } else {
                Some(
                    ryeos_engine::principal_contract::ForwardingAuthorityEvidence {
                        source_node_fingerprint: "66".repeat(32),
                        source_node_grant_hash: "77".repeat(32),
                        delegation_digest: None,
                        delegation_not_after: None,
                    },
                )
            };
            assert!(
                validate_schedule_execution(&value).is_err(),
                "class {class:?}"
            );
        }
    }

    #[test]
    fn authenticated_testimony_refuses_noncanonical_hashes_and_site() {
        let valid = authenticated_execution(AuthorizedKeyPrincipalClass::RemotePrincipal);
        for field in [
            "principal_id",
            "registration_request_hash",
            "effective_origin_site_id",
        ] {
            let mut wire = serde_json::to_value(&valid).unwrap();
            wire["authority"][field] = match field {
                "principal_id" => serde_json::json!(format!("fp:{}", "AA".repeat(32))),
                "registration_request_hash" => serde_json::json!("AA".repeat(32)),
                _ => serde_json::json!("test"),
            };
            let decoded: ScheduleExecution = serde_json::from_value(wire).unwrap();
            assert!(
                validate_schedule_execution(&decoded).is_err(),
                "field {field}"
            );
        }
        for field in ["source_node_fingerprint", "source_node_grant_hash"] {
            let mut wire = serde_json::to_value(&valid).unwrap();
            wire["authority"]["grant_authority"]["forwarding"][field] =
                serde_json::json!("AA".repeat(32));
            let decoded: ScheduleExecution = serde_json::from_value(wire).unwrap();
            assert!(
                validate_schedule_execution(&decoded).is_err(),
                "forwarding {field}"
            );
        }
        let mut wire = serde_json::to_value(&valid).unwrap();
        wire["authority"]["grant_authority"]["principal_grant_hash"] = serde_json::json!("short");
        let decoded: ScheduleExecution = serde_json::from_value(wire).unwrap();
        assert!(validate_schedule_execution(&decoded).is_err());
    }
}

#[cfg(test)]
mod node_tests {
    use super::*;

    #[test]
    fn a_nodes_own_schedule_reads_its_site_and_says_the_node_owns_it() {
        let authority = ScheduleExecutionAuthority::Node {
            principal_id: "fp:node".to_owned(),
            effective_origin_site_id: "site:local".to_owned(),
        };
        assert_eq!(
            authority.node(),
            ScheduleNode {
                site_id: "site:local".to_owned(),
                owned_by_node: true,
            }
        );
    }
}
