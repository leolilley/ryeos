//! `identity.grants.list`: the node's authorized-key grants, on the shared
//! read envelope.
//!
//! A holder admitted at scope any sees every grant file and every revocation
//! tombstone. A holder admitted at scope own sees only the grants of keys
//! whose owner is its own owner (its own grant and the grants of the other keys its owner's pinned
//! principal record adds). The filter runs before
//! a row is built, so another owner's grant never reaches a row, a count, a
//! revision or a cursor.
//!
//! Each current row names the roles its grant holds, the notice and data
//! period those roles state now, and the grant's recorded end with the instant
//! its data is kept until (null when it has none).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::read_envelope::{
    Coverage, CoverageState, CursorCodec, DEFAULT_LIMIT, MAX_LIMIT, Page, ReadEnvelope, TotalBasis,
    authorization_digest, filter_digest, key_id, not_modified, revision_of,
};
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node_runtime::grant_revocation::{
    GrantTombstone, TombstoneState, inspect_tombstones, revocations_dir,
};
use ryeos_node_runtime::identity::{
    AuthorizedKeyError, GrantFileState, VerifiedAuthorizedKeyGrant, inspect_authorized_keys,
};

/// The schema every answer of this read carries.
pub const SCHEMA: &str = "ryeos.read.identity.grants.list/v1";
const CURSOR: CursorCodec = CursorCodec::new("grants_list");
/// Rows are ordered by fingerprint, and a cursor names the last one served.
const ORDER: &str = "fingerprint";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub if_revision: Option<String>,
}

/// Whose grants the caller may see.
enum Reach {
    /// Every grant on the node.
    Everything,
    /// The grants of keys whose owner is this principal.
    Owner(String),
}

fn internal(error: impl std::fmt::Display) -> HandlerError {
    HandlerError::Internal(format!("{error:#}"))
}

fn bare(fingerprint: &str) -> &str {
    fingerprint.strip_prefix("fp:").unwrap_or(fingerprint)
}

/// The typed `fp:` form of a key fingerprint; anything else (a stray file
/// name only a holder at scope any can see) is shown as it is.
fn typed(fingerprint: &str) -> String {
    key_id(fingerprint).unwrap_or_else(|_| fingerprint.to_owned())
}

fn visible(state: &AppState, reach: &Reach, fingerprint: &str) -> bool {
    match reach {
        Reach::Everything => true,
        Reach::Owner(owner) => {
            lillux::crypto::Fingerprint::parse(bare(fingerprint)).is_ok()
                && ryeos_app::project_owner::owner_for(state, fingerprint)
                    .is_ok_and(|resolved| resolved.principal.to_string() == *owner)
        }
    }
}

/// The longest notice and data period the roles a grant names state now, read
/// from the roles at this read. A role that cannot be read leaves both
/// unknown, never a guess.
fn role_terms(state: &AppState, grant: &VerifiedAuthorizedKeyGrant) -> Option<(u64, u64)> {
    let node_fingerprint = state.identity.fingerprint();
    let mut notice = 0;
    let mut data_period = 0;
    for name in &grant.content.roles {
        let role = ryeos_node_runtime::role::Role::read_live(&state.engine, name, node_fingerprint)
            .ok()?;
        notice = notice.max(role.notice_before_end_days);
        data_period = data_period.max(role.data_period_days);
    }
    Some((notice, data_period))
}

fn current_row(state: &AppState, grant: &VerifiedAuthorizedKeyGrant) -> Value {
    let terms = role_terms(state, grant);
    let kept_until = grant.ends_at.zip(terms).map(|(ends_at, (_, days))| {
        lillux::time::iso8601_from_unix_secs(ends_at.saturating_add(days.saturating_mul(86_400)))
    });
    json!({
        "fingerprint": typed(&grant.fingerprint),
        "label": grant.label(),
        "principal_class": grant.principal_class.as_str(),
        "scopes": grant.content.capability_names(),
        "issued": grant.issued,
        "created_at": grant.created_at,
        "expires_at": grant.expires_at.to_grant_text(),
        "state": "current",
        "roles": grant.content.roles,
        "notice_before_end_days": terms.map(|(notice, _)| notice),
        "data_period_days": terms.map(|(_, days)| days),
        "ends_at": grant.ends_at.map(lillux::time::iso8601_from_unix_secs),
        "data_kept_until": kept_until,
    })
}

/// A grant this node cannot present as current: only its fingerprint and why
/// it is not current are known.
fn unusable_row(fingerprint: &str, state: &str) -> Value {
    json!({
        "fingerprint": typed(fingerprint),
        "label": null,
        "principal_class": null,
        "scopes": null,
        "issued": null,
        "created_at": null,
        "expires_at": null,
        "state": state,
        "roles": null,
        "notice_before_end_days": null,
        "data_period_days": null,
        "ends_at": null,
        "data_kept_until": null,
    })
}

/// Every grant the caller may see, ordered by fingerprint, with whether the
/// revocation ledger could be read in full.
fn rows_for(state: &AppState, reach: &Reach) -> HandlerResult<(Vec<(String, Value)>, bool)> {
    let auth_dir = &state.config.authorized_keys_dir;
    let inspections = inspect_authorized_keys(auth_dir, &state.identity).map_err(internal)?;
    let ledger =
        inspect_tombstones(&revocations_dir(auth_dir), &state.identity).map_err(internal)?;
    let mut rows: BTreeMap<String, Value> = BTreeMap::new();
    let mut on_disk: BTreeSet<String> = BTreeSet::new();
    for inspection in inspections {
        let name = bare(&inspection.name).to_owned();
        on_disk.insert(name.clone());
        if !visible(state, reach, &name) {
            continue;
        }
        let row = match &inspection.state {
            GrantFileState::Current(grant) => current_row(state, grant),
            GrantFileState::Stale(AuthorizedKeyError::Revoked { .. }) => {
                unusable_row(&name, "revoked")
            }
            GrantFileState::Stale(_) => unusable_row(&name, "stale"),
            GrantFileState::Invalid(_) => unusable_row(&name, "invalid"),
        };
        rows.insert(typed(&name), row);
    }
    // A revoked grant's file is removed once its tombstone is written, so the
    // ledger is where it stays listed. A key granted afresh after a
    // revocation is listed by its new grant file alone.
    let mut ledger_whole = true;
    let mut latest: BTreeMap<String, GrantTombstone> = BTreeMap::new();
    for entry in ledger {
        match entry.state {
            TombstoneState::Sound(tombstone) => {
                let key = bare(&tombstone.fingerprint).to_owned();
                if on_disk.contains(&key) {
                    continue;
                }
                match latest.get(&key) {
                    Some(held) if held.revoked_at >= tombstone.revoked_at => {}
                    _ => {
                        latest.insert(key, *tombstone);
                    }
                }
            }
            TombstoneState::Invalid(_) => ledger_whole = false,
        }
    }
    for (key, _) in latest {
        if visible(state, reach, &key) {
            rows.insert(typed(&key), unusable_row(&key, "revoked"));
        }
    }
    Ok((rows.into_iter().collect(), ledger_whole))
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    let limit = req.limit.unwrap_or(DEFAULT_LIMIT);
    if limit == 0 || limit > MAX_LIMIT {
        return Err(typed_refusal(
            "grants_limit_out_of_range",
            400,
            format!("limit must be between 1 and {MAX_LIMIT}"),
        ));
    }
    // Who reaches every grant is the scope the gate admitted the call at, not
    // who the caller is: a holder at scope any sees all of them, a holder at
    // scope own the grants of keys with its own owner.
    let reach = if ctx.reaches_every_owner() {
        Reach::Everything
    } else {
        let resolved =
            ryeos_app::project_owner::owner_for(&state, &ctx.fingerprint).map_err(|_| {
                typed_refusal(
                    "grants_owner_unresolved",
                    403,
                    "this key has no owner on this node",
                )
            })?;
        Reach::Owner(resolved.principal.to_string())
    };
    let filter = filter_digest(&json!({
        "reach": match &reach {
            Reach::Everything => json!("everything"),
            Reach::Owner(owner) => json!({"owner": owner}),
        },
    }))?;
    let after = req
        .cursor
        .as_deref()
        .map(|cursor| CURSOR.decode(cursor, &filter, ORDER))
        .transpose()?;
    let authorization = authorization_digest(
        &ctx.fingerprint,
        &ctx.scopes,
        state.node_policy.generation_digest(),
    );
    let if_revision = req.if_revision;
    tokio::task::spawn_blocking(move || {
        let (rows, ledger_whole) = rows_for(&state, &reach)?;
        let digest_input: Vec<&Value> = rows.iter().map(|(_, row)| row).collect();
        let rows_digest = filter_digest(&digest_input)?;
        let revision = revision_of(
            CURSOR.read,
            &authorization,
            &[("rows", rows_digest.as_str())],
            &filter,
        );
        if let Some(unchanged) = not_modified(if_revision.as_deref(), &revision) {
            return serde_json::to_value(unchanged).map_err(internal);
        }
        let total = rows.len() as u64;
        let remaining: Vec<(String, Value)> = rows
            .into_iter()
            .filter(|(key, _)| after.as_ref().is_none_or(|last| key > last))
            .collect();
        let more = remaining.len() > limit;
        let page: Vec<(String, Value)> = remaining.into_iter().take(limit).collect();
        let next_cursor = match (more, page.last()) {
            (true, Some((last, _))) => Some(CURSOR.encode(&filter, ORDER, last)),
            _ => None,
        };
        let coverage = if ledger_whole {
            Coverage::complete()
        } else {
            Coverage::with_reason(CoverageState::Partial, "revocation_ledger_unreadable")
        };
        let envelope = ReadEnvelope::rows(
            SCHEMA,
            revision,
            coverage,
            page.into_iter().map(|(_, row)| row).collect(),
            Page {
                next_cursor,
                total: Some(total),
                total_basis: TotalBasis::Exact,
            },
            BTreeMap::new(),
        );
        serde_json::to_value(envelope).map_err(internal)
    })
    .await
    .map_err(|error| HandlerError::Internal(format!("grants list task failed: {error}")))?
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:identity/grants/list",
    endpoint: "identity.grants.list",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
