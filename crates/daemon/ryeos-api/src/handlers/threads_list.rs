//! `threads.list` — the thread listing every client reads, on the shared read
//! envelope.
//!
//! The projection supplies bounded candidate locators, never read authority.
//! Each candidate's signed thread subject is judged by the caller's thread
//! reader (a browser seat's sealed reader, or the caller's own key) and must
//! match the listed row field for field before the row is shown. Candidates
//! are narrowed only by the reader: a seat sealed to a project by that
//! project's registered checkouts, any other seat by its own launches, a
//! signed key not at all unless it names a project by identity. A signed
//! key's reader reaches the owners the service gate's scope reaches: every
//! owner at scope any, the named identities at scope named owners. The answer
//! is `observed`, never `complete`: a bounded walk cannot prove absence.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::owner_filter::OwnerFilter;
use crate::read_envelope::{
    Coverage, CoverageState, CursorCodec, Page, ReadEnvelope, SignerEntry, TotalBasis,
    authorization_digest, filter_digest, key_id, not_modified, page_limit, revision_of,
    signers_table,
};
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::seat_authority::{SeatProjectState, ThreadReader};
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_runtime::grant_check::Proof;
use ryeos_state::project_identity::ProjectIdentity;
use ryeos_state::queries::{ThreadListCursor, ThreadSort};

/// The capability the gate admits this service with.
const CAPABILITY: &str = "ryeos.execute.service.threads/list";

/// The schema every answer of this read carries.
pub const SCHEMA: &str = "ryeos.read.threads.list/v1";
const CURSOR: CursorCodec = CursorCodec::new("threads_list");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub if_revision: Option<String>,
    /// Row order: `default` (oldest-first), `newest` (newest-first), or
    /// `watch` (active-first, then newest).
    #[serde(default)]
    pub sort: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub requested_by: Option<String>,
    /// Live (non-terminal) threads only. A view sends a bool; a typed filter
    /// sends text.
    #[serde(default)]
    pub active: Option<ActiveFilter>,
    /// Cohort filter: keep only threads carrying facet `key == value`. Both
    /// are given together, or neither.
    #[serde(default)]
    pub facet_key: Option<String>,
    #[serde(default)]
    pub facet_value: Option<String>,
    #[serde(default)]
    pub exclude_item_prefixes: Vec<String>,
    /// A project, by identity (`pid:v1:<hex>/<name>`), to narrow to. Never a
    /// path.
    #[serde(default)]
    pub project: Option<String>,
    /// Also list threads of kinds whose profile declares `exact_id_only`.
    /// Each row is still judged as any other.
    #[serde(default)]
    pub include_exact_id_only: bool,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum ActiveFilter {
    Flag(bool),
    Text(String),
}

impl ActiveFilter {
    fn active(&self) -> bool {
        match self {
            Self::Flag(active) => *active,
            Self::Text(value) => matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "active" | "live" | "running"
            ),
        }
    }
}

/// A blank text filter is no filter: a client sends `""` for an unset facet.
fn text_filter(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// The caller's reader and filter as they enter the cursor and the revision.
#[derive(Serialize)]
struct FilterKey<'a> {
    reader: String,
    sort: &'a str,
    status: &'a Option<String>,
    kind: &'a Option<String>,
    requested_by: &'a Option<String>,
    active: bool,
    facet: &'a Option<(String, String)>,
    exclude_item_prefixes: &'a [String],
    project: Option<String>,
    include_exact_id_only: bool,
}

/// Where the candidate walk may look, from the reader alone.
struct Narrowing {
    principal: Option<String>,
    project_roots: Option<Vec<PathBuf>>,
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    proof: &Proof,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    let (sort, order) = match req.sort.as_deref() {
        None | Some("default") => (ThreadSort::Default, "default"),
        Some("newest") => (ThreadSort::Newest, "newest"),
        Some("watch") => (ThreadSort::Watch, "watch"),
        Some(other) => {
            return Err(typed_refusal(
                "thread_list_sort_invalid",
                400,
                format!("invalid sort '{other}': expected one of default | newest | watch"),
            ));
        }
    };
    let facet = match (text_filter(req.facet_key), text_filter(req.facet_value)) {
        (Some(key), Some(value)) => Some((key, value)),
        (None, None) => None,
        _ => {
            return Err(typed_refusal(
                "thread_list_facet_incomplete",
                400,
                "facet_key and facet_value must be given together",
            ));
        }
    };
    let named_project = text_filter(req.project)
        .map(|project| parse_project(&project))
        .transpose()?;
    let limit = page_limit(req.limit)?;
    let status = text_filter(req.status);
    let kind = text_filter(req.kind);
    let requested_by = text_filter(req.requested_by);
    let active = req.active.as_ref().is_some_and(ActiveFilter::active);
    let exclude_item_prefixes = req
        .exclude_item_prefixes
        .into_iter()
        .filter_map(|prefix| text_filter(Some(prefix)))
        .collect::<Vec<_>>();

    // A caller that reads no thread (no key, or a raw browser session) gets
    // an empty answer, never a reader made up from its principal string.
    // The reader reaches the owners the gate's scope reaches.
    let scope = OwnerFilter::for_call(&ctx, &state.engine.trust_store, proof, CAPABILITY);
    let Some(reader) = scope.thread_reader(&ctx) else {
        return empty_answer(&ctx, &state);
    };
    let narrowing = narrowing(
        &state,
        &reader,
        ctx.has_seat_reader(),
        named_project.as_ref(),
    )?;

    let filter_key = FilterKey {
        reader: reader.judgement_text(),
        sort: order,
        status: &status,
        kind: &kind,
        requested_by: &requested_by,
        active,
        facet: &facet,
        exclude_item_prefixes: &exclude_item_prefixes,
        project: named_project.as_ref().map(ToString::to_string),
        include_exact_id_only: req.include_exact_id_only,
    };
    let filter = filter_digest(&filter_key)?;
    let start = req
        .cursor
        .as_deref()
        .map(|cursor| decode_position(&CURSOR.decode(cursor, &filter, order)?))
        .transpose()?;

    let exclude_kinds = if req.include_exact_id_only {
        Vec::new()
    } else {
        state.threads.kind_profiles().exact_id_only_kinds()
    };
    let list_filter = ryeos_state::queries::ThreadListFilter {
        principal: narrowing.principal,
        owner: None,
        status,
        kind,
        requested_by,
        facet,
        active_only: active,
        exclude_item_prefixes,
        exclude_kinds,
        project_roots: narrowing.project_roots,
    };

    let mut projects = BTreeMap::new();
    let mut refreshed = BTreeMap::new();
    let walk = ryeos_app::thread_list_read::collect_authorized_thread_items(
        limit,
        sort,
        start,
        |page_limit, cursor| {
            state
                .state_store
                .list_threads_candidate_page(page_limit, &list_filter, sort, cursor)
        },
        |item| {
            let signed = match ryeos_app::seat_authority::authorize_exact_thread_subjects(
                &ctx,
                &state,
                &reader,
                &[&item.thread_id],
            ) {
                Ok(mut subjects) => subjects.pop().expect("one subject requested"),
                Err(HandlerError::NotFound) => return Ok(false),
                Err(error) => return Err(anyhow::Error::from(error)),
            };
            if ryeos_app::thread_list_read::listed_thread_matches_signed_subject(item, &signed) {
                projects.insert(item.thread_id.clone(), signed_project(&signed));
                return Ok(true);
            }
            // The page and the subject were read under two locks, so a
            // thread that moved on in between differs from its subject. Read
            // its row and subject again under one lock: the row is listed
            // only when that pair agrees and the reader is still admitted; a
            // pair that disagrees under one lock refuses the list.
            let Some((fresh, subject)) = state
                .state_store
                .listed_thread_and_subject(&item.thread_id)?
            else {
                return Ok(false);
            };
            if !reader.admits(&state.engine.trust_store, &subject) {
                return Ok(false);
            }
            if !ryeos_app::thread_list_read::listed_thread_matches_signed_subject(&fresh, &subject)
            {
                return Err(anyhow::Error::from(HandlerError::NotFound));
            }
            if !fresh_row_still_selected(&fresh, &subject, &list_filter) {
                return Ok(false);
            }
            projects.insert(item.thread_id.clone(), signed_project(&subject));
            refreshed.insert(item.thread_id.clone(), fresh);
            Ok(true)
        },
    )
    .map_err(handler_error)?;
    let listed_items = walk
        .items
        .into_iter()
        .map(|item| refreshed.remove(&item.thread_id).unwrap_or(item))
        .collect();

    let next_cursor = (!walk.source_ended)
        .then_some(walk.last.as_ref())
        .flatten()
        .map(|last| CURSOR.encode(&filter, order, &encode_position(last)));
    let views = state
        .threads
        .display_verified_thread_list_items(listed_items)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    let mut keys = Vec::new();
    let mut rows = Vec::with_capacity(views.len());
    for view in views {
        let mut row = serde_json::to_value(&view)
            .map_err(|error| HandlerError::Internal(error.to_string()))?;
        let project = projects.remove(&view.item.thread_id).flatten().map(
            |identity| json!({"identity": identity.to_string(), "name": identity.name().as_str()}),
        );
        row["project"] = project.unwrap_or(Value::Null);
        if let Some(key) = view.item.requested_by.as_deref() {
            keys.push(key.to_owned());
        }
        rows.push(row);
    }

    let rows_digest = lillux::sha256_hex(
        serde_json::to_vec(&json!({"rows": rows, "next_cursor": next_cursor}))
            .map_err(|error| HandlerError::Internal(error.to_string()))?
            .as_slice(),
    );
    let authorization = authorization_digest(
        &reader.judgement_text(),
        &ctx.scopes,
        state.node_policy.generation_digest(),
    );
    let revision = revision_of(
        CURSOR.read,
        &authorization,
        &[("rows", rows_digest.as_str())],
        &filter,
    );
    if let Some(unchanged) = not_modified(req.if_revision.as_deref(), &revision) {
        return serde_json::to_value(unchanged)
            .map_err(|error| HandlerError::Internal(error.to_string()));
    }
    let envelope = ReadEnvelope::rows(
        SCHEMA,
        revision,
        Coverage::with_reason(CoverageState::Observed, "projection_locator_not_exhaustive"),
        rows,
        Page {
            next_cursor,
            total: None,
            total_basis: TotalBasis::Unknown,
        },
        signers_for(&keys, &state)?,
    );
    serde_json::to_value(envelope).map_err(|error| HandlerError::Internal(error.to_string()))
}

/// The answer for a caller that reads no thread: no rows, and nothing more
/// to page.
fn empty_answer(ctx: &HandlerContext, state: &AppState) -> HandlerResult<Value> {
    let authorization = authorization_digest(
        &ctx.fingerprint,
        &ctx.scopes,
        state.node_policy.generation_digest(),
    );
    let revision = revision_of(CURSOR.read, &authorization, &[], "no_reader");
    let envelope: ReadEnvelope<Value> = ReadEnvelope::rows(
        SCHEMA,
        revision,
        Coverage::complete(),
        Vec::new(),
        Page {
            next_cursor: None,
            total: Some(0),
            total_basis: TotalBasis::Exact,
        },
        BTreeMap::new(),
    );
    serde_json::to_value(envelope).map_err(|error| HandlerError::Internal(error.to_string()))
}

/// A project named by identity. A path is refused: candidates are never
/// narrowed by a location the caller supplies.
fn parse_project(project: &str) -> HandlerResult<ProjectIdentity> {
    project.parse::<ProjectIdentity>().map_err(|_| {
        typed_refusal(
            "thread_list_project_not_identity",
            400,
            "project names a project identity (pid:v1:<hex>/<name>), never a path",
        )
    })
}

/// Where the walk may look. A seat reads only its own sealed project, so a
/// seat naming any other project is refused, as a seat with no project
/// naming one is.
fn narrowing(
    state: &AppState,
    reader: &ThreadReader,
    seat: bool,
    named: Option<&ProjectIdentity>,
) -> HandlerResult<Narrowing> {
    if seat {
        return match (reader.seat_project(), named) {
            (SeatProjectState::Stated(sealed), named)
                if named.is_none_or(|named| named == sealed) =>
            {
                Ok(Narrowing {
                    principal: None,
                    project_roots: Some(registered_checkouts(state, sealed)),
                })
            }
            (_, Some(_)) => Err(HandlerError::Forbidden(
                "no_project_bound: this seat reads only the project it was opened on".to_owned(),
            )),
            (_, None) => Ok(Narrowing {
                principal: Some(reader.key().to_owned()),
                project_roots: None,
            }),
        };
    }
    Ok(Narrowing {
        principal: None,
        project_roots: named.map(|project| registered_checkouts(state, project)),
    })
}

/// The checkouts the node's registry holds for `identity`. A locator only:
/// every row found there is still judged against its signed subject.
fn registered_checkouts(state: &AppState, identity: &ProjectIdentity) -> Vec<PathBuf> {
    ryeos_app::live_project_path::registered_checkout_identities(state)
        .into_iter()
        .filter(|(_, registered)| registered == identity)
        .map(|(path, _)| path)
        .collect()
}

/// The project a signed subject states, from its project authority, never
/// from the checkout path.
pub(crate) fn signed_project(
    signed: &ryeos_app::state_store::AuthoritativeThreadSubject,
) -> Option<ProjectIdentity> {
    use ryeos_state::objects::ExecutionProjectAuthority;
    match &signed.project_authority {
        ExecutionProjectAuthority::LiveProject { signer_project, .. }
        | ExecutionProjectAuthority::PinnedGeneration { signer_project, .. } => {
            signer_project.identity().cloned()
        }
        ExecutionProjectAuthority::Projectless { .. } => None,
    }
}

fn encode_position(cursor: &ThreadListCursor) -> String {
    json!([cursor.created_at, cursor.thread_id, cursor.watch_terminal]).to_string()
}

fn decode_position(position: &str) -> HandlerResult<ThreadListCursor> {
    let invalid = || {
        HandlerError::BadRequest(
            "threads_list_cursor_invalid: not a cursor for this read; start again without a cursor"
                .to_owned(),
        )
    };
    let (created_at, thread_id, watch_terminal): (String, String, bool) =
        serde_json::from_str(position).map_err(|_| invalid())?;
    if created_at.is_empty() || thread_id.is_empty() {
        return Err(invalid());
    }
    Ok(ThreadListCursor {
        created_at,
        thread_id,
        watch_terminal,
    })
}

/// The signers side table for the launching keys an answer names.
pub(crate) fn signers_for(
    keys: &[String],
    state: &AppState,
) -> HandlerResult<BTreeMap<String, SignerEntry>> {
    let mut valid = keys
        .iter()
        .map(String::as_str)
        .filter(|key| key_id(key).is_ok())
        .collect::<Vec<_>>();
    valid.sort_unstable();
    valid.dedup();
    if valid.is_empty() {
        return Ok(BTreeMap::new());
    }
    let view = ryeos_node::trust_registry::load_view(&state.config.app_root)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    signers_table(valid, &view, state.identity.fingerprint())
}

/// Whether a row re-read after it moved on still meets the list's filters on
/// the fields that move: its status and whether it is active.
fn fresh_row_still_selected(
    fresh: &ryeos_app::state_store::ThreadListItem,
    subject: &ryeos_app::state_store::AuthoritativeThreadSubject,
    filter: &ryeos_state::queries::ThreadListFilter,
) -> bool {
    let status_selected = filter
        .status
        .as_deref()
        .is_none_or(|status| fresh.status.contains(status));
    status_selected && !(filter.active_only && subject.status.is_terminal())
}

pub(crate) fn handler_error(error: anyhow::Error) -> HandlerError {
    match error.downcast::<HandlerError>() {
        Ok(error) => error,
        Err(error) => HandlerError::Internal(format!("{error:#}")),
    }
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:threads/list",
    endpoint: "threads.list",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, &proof, state).await.map_err(Into::into)
        })
    },
};
