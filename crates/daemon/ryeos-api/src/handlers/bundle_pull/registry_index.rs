//! `bundle.registry-index`: what the pinned registry's signed index lists
//! against what this node has installed, and what a pull of each entry would
//! do now. A read: it fetches and verifies the index as the pull does, checks
//! it against the high-water without advancing it, judges each entry with the
//! functions the pull calls before it fetches anything, and writes nothing.

use std::sync::Arc;

use ryeos_bundle::update::LaneCoordinate;
use ryeos_engine::trust::IndexEntry;
use ryeos_node_runtime::node_config_source::BundleRecord;
use serde_json::{Value, json};

use super::index_fetch::fetch_verified_index;
use super::{
    PullRefusal, PullUpdate, Update, installed_bundles, judge_update_held, plan_entry,
    publisher_admitted, registry_refusal,
};
use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node::bundle_install::lane_update;

/// The most entries the read answers. A longer index is refused, never cut
/// short: a list that stops part way reads as a complete one.
const MAX_ENTRIES: usize = 512;

/// The code of an index that lists more than [`MAX_ENTRIES`].
pub const INDEX_TOO_LARGE: &str = "registry_index_too_large";

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Request {
    /// The pinned registry to read, or the only one pinned.
    pub registry: Option<String>,
    /// Lift the refusal of hosts that are, or resolve to, loopback, private,
    /// link-local or metadata addresses. The gate asks for the same
    /// capability the pull asks for.
    pub allow_internal: bool,
}

/// What this node holds under an entry's name.
fn held_answer(registration: Option<&BundleRecord>, entry: &IndexEntry) -> Value {
    match registration {
        None => json!({ "state": "none" }),
        Some(BundleRecord { lane: None, .. }) => json!({ "state": "native" }),
        Some(BundleRecord {
            lane: Some(marker), ..
        }) if marker.record_hash == entry.record_hash => {
            json!({ "state": "this_record", "version": marker.bundle_version })
        }
        Some(BundleRecord {
            lane: Some(marker), ..
        }) => {
            json!({ "state": "other_version", "version": marker.bundle_version })
        }
    }
}

/// A refusal as the read lists it: the code and the text the pull would
/// refuse with. A failure that is not a refusal of the pull is the read's own.
fn refusal_answer(error: HandlerError) -> HandlerResult<Value> {
    match error {
        HandlerError::Structured { code, body, .. } => Ok(json!({
            "action": "refused",
            "code": code,
            "message": body.get("error").cloned().unwrap_or(Value::Null),
        })),
        other => Err(other),
    }
}

/// What the entries of one verified index are judged against: the index,
/// this node's installed bundles, and which publishers it pins.
pub(super) struct Judged<'a> {
    pub node_fingerprint: &'a str,
    pub sequence: u64,
    pub entries: &'a [IndexEntry],
    pub installed: &'a std::collections::BTreeMap<String, ryeos_bundle::requirements::Installed>,
    pub is_pinned: &'a dyn Fn(&str) -> bool,
}

/// What a pull of `entry` would do now, from the functions the pull calls
/// before it fetches anything. `dependents` are the other installed bundles'
/// requirements on the name, for a name this node holds.
pub(super) fn pull_would(
    judged: &Judged<'_>,
    entry: &IndexEntry,
    registration: Option<BundleRecord>,
    dependents: &[(
        String,
        Vec<ryeos_engine::bundle_requirement::BundleRequirement>,
    )],
) -> HandlerResult<Value> {
    use ryeos_engine::trust::IndexLane;
    if entry.lane != IndexLane::Publication {
        return refusal_answer(
            PullRefusal::IndexLaneUnsupported {
                name: entry.name.clone(),
                version: entry.version.clone(),
                lane: "native",
            }
            .into_handler_error(),
        );
    }
    if registration.is_some() {
        let target = LaneCoordinate {
            publisher_fingerprint: entry.publisher.clone(),
            node_fingerprint: judged.node_fingerprint.to_owned(),
            index_sequence: Some(judged.sequence),
            version: entry.version.clone(),
            record_hash: entry.record_hash.clone(),
        };
        return match judge_update_held(
            registration,
            &entry.name,
            &target,
            dependents,
            Update {
                allow_rollback: false,
            },
        ) {
            Ok(PullUpdate::AlreadyCurrent { version }) => {
                Ok(json!({ "action": "already_current", "version": version }))
            }
            Ok(PullUpdate::Replace { installed_version }) => Ok(json!({
                "action": "update",
                "from_version": installed_version,
                "to_version": entry.version,
            })),
            Err(error) => refusal_answer(error),
        };
    }
    let candidates: Vec<_> = judged.entries.iter().map(plan_entry).collect();
    match ryeos_bundle::dependency_plan::plan_pull(
        &plan_entry(entry),
        &candidates,
        judged.installed,
        judged.is_pinned,
    ) {
        Ok(plan) => Ok(json!({
            "action": "fetch",
            "fetch": plan.fetch.iter().map(|planned| json!({
                "name": planned.name,
                "version": planned.version,
                "record_hash": planned.record_hash,
            })).collect::<Vec<_>>(),
            "met_by_installed": plan.met_by_installed.iter().map(|(requirement, installed)| json!({
                "name": requirement.name,
                "requires": requirement.version,
                "installed_version": installed,
            })).collect::<Vec<_>>(),
        })),
        Err(refusal) => Ok(json!({
            "action": "refused",
            "code": refusal.code(),
            "message": refusal.to_string(),
        })),
    }
}

/// One entry as the read lists it.
pub(super) fn entry_view(
    judged: &Judged<'_>,
    entry: &IndexEntry,
    registration: Option<BundleRecord>,
    dependents: &[(
        String,
        Vec<ryeos_engine::bundle_requirement::BundleRequirement>,
    )],
) -> HandlerResult<Value> {
    let held_view = held_answer(registration.as_ref(), entry);
    let would = pull_would(judged, entry, registration, dependents)?;
    Ok(json!({
        "name": entry.name,
        "version": entry.version,
        "publisher": entry.publisher,
        "lane": match entry.lane {
            ryeos_engine::trust::IndexLane::Publication => "publication",
            ryeos_engine::trust::IndexLane::Native => "native",
        },
        "record_hash": entry.record_hash,
        "publication_id": entry.id,
        "held": held_view,
        "pull_would": would,
    }))
}

/// An index that lists more than [`MAX_ENTRIES`] is refused, never cut short.
pub(super) fn refuse_too_large(registry: &str, listed: usize) -> HandlerResult<()> {
    if listed > MAX_ENTRIES {
        return Err(super::coded(
            INDEX_TOO_LARGE,
            422,
            format!(
                "the registry `{registry}` lists {listed} bundles; the read answers at most {MAX_ENTRIES}"
            ),
        ));
    }
    Ok(())
}

pub async fn handle(
    req: Request,
    _ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    // The gate judged the capability, and `pull.internal` for
    // `allow_internal: true`, before anything is fetched. Nothing here is
    // written.
    let refuse = PullRefusal::into_handler_error;
    let registry =
        crate::registry_pin::choose_registry(&state.config.app_root, req.registry.as_deref())
            .map_err(registry_refusal)?;
    let http = super::PublicHttp::new(req.allow_internal).map_err(refuse)?;
    let verified = fetch_verified_index(&http, &state, &registry, req.allow_internal).await?;
    let entries = &verified.index.body.entries;
    refuse_too_large(&registry, entries.len())?;
    // The comparison the pull makes, with nothing written.
    let admission = crate::registry_pin::check_index(
        &state.config.app_root,
        &registry,
        verified.index.body.sequence,
        &verified.digest,
    )
    .map_err(registry_refusal)?;

    let (installed, _) = installed_bundles(&state).map_err(|error| {
        refuse(PullRefusal::Malformed(format!(
            "read this node's installed bundles: {error:#}"
        )))
    })?;
    let trust = &state.engine.node_trust_store;
    let is_pinned = |publisher: &str| publisher_admitted(trust, publisher);
    let judged = Judged {
        node_fingerprint: &verified.pin.node_fingerprint,
        sequence: verified.index.body.sequence,
        entries,
        installed: &installed,
        is_pinned: &is_pinned,
    };
    let mut listed = Vec::with_capacity(entries.len());
    for entry in entries {
        let registration = lane_update::registration_of(&state.config.app_root, trust, &entry.name)
            .map_err(super::classify)?;
        let dependents = if registration.is_none() {
            Vec::new()
        } else {
            lane_update::installed_dependents(&state.config.app_root, trust, &entry.name)
                .map_err(super::classify)?
        };
        listed.push(entry_view(&judged, entry, registration, &dependents)?);
    }
    Ok(json!({
        "registry": registry,
        "index_sequence": verified.index.body.sequence,
        "newer_than_seen": matches!(admission, crate::registry_pin::Admission::Advanced),
        "entries": listed,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:bundle/registry-index",
    endpoint: "bundle.registry-index",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = if params.is_null() {
                Request::default()
            } else {
                crate::handler_error::parse_request(params)?
            };
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
