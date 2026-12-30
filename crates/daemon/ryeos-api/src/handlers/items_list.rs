//! `items.list` — the items a caller may enumerate, on the shared read
//! envelope.
//!
//! The walk covers the engine's resolution roots only: the caller's admitted
//! project, when it has one, and the node's registered bundle roots. Node
//! configuration is never an item root. Those bundle roots come from the
//! node's verified bundle generation, which holds only the bundles that
//! loaded: a laned bundle left out by the lane audit, or a bundle the node
//! refused, is not among them, so it is never listed.
//!
//! Scope comes from the caller's reader. A seat sealed to a project reads
//! that project's items; any other seat reads bundle items only. A signed
//! key reads bundle items, plus a project it names by identity when one of
//! that project's registered checkouts is admitted to the key. The read
//! opens its own pinned directory on the admitted checkout and never takes a
//! directory or a path from the request.
//!
//! Each row's trust class is judged here, against the bytes this read holds,
//! and a name read from an item is shown only for an item judged trusted.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::read_envelope::{
    Coverage, CoverageState, CursorCodec, Page, ReadEnvelope, SignerEntry, TotalBasis,
    authorization_digest, filter_digest, key_id, not_modified, page_limit, revision_of,
    signers_table,
};
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::item_trust::{classify_trust_of_source, label_for_bare_id, namespace_for_bare_id};
use ryeos_app::seat_authority::{SeatProjectState, ThreadReader};
use ryeos_app::state::AppState;
use ryeos_engine::contracts::{ItemSpace, LogicalProject};
use ryeos_engine::item_display_name::{NameSource, display_name};
use ryeos_engine::item_resolution::{ResolutionResult, ResolutionRoots};
use ryeos_engine::kind_registry::KindSchema;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_state::project_identity::ProjectIdentity;

/// The schema every answer of this read carries.
pub const SCHEMA: &str = "ryeos.read.items.list/v1";
const CURSOR: CursorCodec = CursorCodec::new("items_list");
/// The one order this read has.
const ORDER: &str = "kind_canonical_ref";
/// The most refs one answer scans. A walk that reaches it stops and answers
/// `partial` with `items_walk_bound`, never a silent cut.
const MAX_REFS_SCANNED: usize = 20_000;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub if_revision: Option<String>,
    /// Only items of this kind.
    #[serde(default)]
    pub kind: Option<String>,
    /// Only items whose winning candidate is in this space: `project` or
    /// `bundle`.
    #[serde(default)]
    pub space: Option<String>,
    /// Case-insensitive substring of the bare id or its label.
    #[serde(default)]
    pub query: Option<String>,
    /// Also list each row's lower-precedence candidates.
    #[serde(default)]
    pub include_shadowed: bool,
    /// A project, by identity (`pid:v1:<hex>/<name>`). Never a path.
    #[serde(default)]
    pub project: Option<String>,
}

/// A blank text filter is no filter: a client sends `""` for an unset one.
fn text_filter(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// The caller's reader and filter as they enter the cursor and the revision.
#[derive(Serialize)]
struct FilterKey<'a> {
    reader: String,
    kind: &'a Option<String>,
    space: Option<&'static str>,
    query: &'a Option<String>,
    include_shadowed: bool,
    project: Option<String>,
}

/// One listed item.
#[derive(Debug, Clone, Serialize)]
struct Row {
    canonical_ref: String,
    kind: String,
    bare_id: String,
    namespace: Option<String>,
    label: String,
    space: &'static str,
    executable: bool,
    trust: RowTrust,
    name: RowName,
    source_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    shadowed: Option<Vec<Shadowed>>,
}

#[derive(Debug, Clone, Serialize)]
struct RowTrust {
    class: String,
    reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct RowName {
    text: String,
    source: NameSource,
}

#[derive(Debug, Clone, Serialize)]
struct Shadowed {
    space: &'static str,
    label: String,
    path: String,
}

/// A row with the signer its trust judgement read, which enters only the
/// revision and the envelope's signers table.
struct Listed {
    row: Row,
    signer: Option<String>,
}

/// The project this read resolves, admitted to the caller's key.
struct AdmittedProject {
    canonical: PathBuf,
    directory: lillux::PinnedDirectory,
    logical: LogicalProject,
}

/// What one walk over the roots saw.
#[derive(Default)]
struct Walk {
    listed: Vec<Listed>,
    unresolved: usize,
    unenumerated_kinds: usize,
    bounded: bool,
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    handle_bounded(req, ctx, state, MAX_REFS_SCANNED).await
}

/// `handle` with the walk's ref bound named. The bound is never a request
/// field: the service always passes `MAX_REFS_SCANNED`, and only a test that
/// must reach the bound with a few items passes a lower one.
#[doc(hidden)]
pub async fn handle_bounded(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
    scan_limit: usize,
) -> HandlerResult<Value> {
    let space = parse_space(text_filter(req.space))?;
    let named_project = text_filter(req.project)
        .map(|project| parse_project(&project))
        .transpose()?;
    let limit = page_limit(req.limit)?;
    let kind = text_filter(req.kind);
    let query = text_filter(req.query).map(|query| query.to_lowercase());

    // A caller that reads nothing (no key, or a raw browser session) gets an
    // empty answer, never a reader made up from its principal string.
    let Some(reader) = ctx.thread_reader() else {
        return empty_answer(&ctx, &state);
    };
    let project = project_scope(
        &state,
        &ctx,
        &reader,
        ctx.has_seat_reader(),
        named_project.as_ref(),
    )?;

    let filter_key = FilterKey {
        reader: reader.judgement_text(),
        kind: &kind,
        space: space.map(|space| space.as_str()),
        query: &query,
        include_shadowed: req.include_shadowed,
        project: named_project.as_ref().map(ToString::to_string),
    };
    let filter = filter_digest(&filter_key)?;
    let start = req
        .cursor
        .as_deref()
        .map(|cursor| decode_position(&CURSOR.decode(cursor, &filter, ORDER)?))
        .transpose()?;

    let walk = walk_items(
        &state,
        project.as_ref(),
        kind.as_deref(),
        space,
        query.as_deref(),
        req.include_shadowed,
        scan_limit,
    );

    let mut by_kind: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_space: BTreeMap<&'static str, u64> = BTreeMap::new();
    for listed in &walk.listed {
        *by_kind.entry(listed.row.kind.clone()).or_default() += 1;
        *by_space.entry(listed.row.space).or_default() += 1;
    }
    let rows_digest = digest_rows(&walk.listed)?;

    let after = match &start {
        Some((kind, canonical_ref)) => walk.listed.partition_point(|listed| {
            (listed.row.kind.as_str(), listed.row.canonical_ref.as_str())
                <= (kind.as_str(), canonical_ref.as_str())
        }),
        None => 0,
    };
    let page = &walk.listed[after.min(walk.listed.len())..];
    let shown = &page[..limit.min(page.len())];
    let next_cursor = (page.len() > shown.len())
        .then(|| shown.last())
        .flatten()
        .map(|last| {
            CURSOR.encode(
                &filter,
                ORDER,
                &encode_position(&last.row.kind, &last.row.canonical_ref),
            )
        });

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

    let exact = !walk.bounded && walk.unenumerated_kinds == 0;
    let coverage = coverage_of(&walk, scan_limit)
        .with_extra("by_kind", json!(by_kind))
        .with_extra("by_space", json!(by_space));
    let signers = shown
        .iter()
        .filter_map(|listed| listed.signer.clone())
        .collect::<Vec<_>>();
    let rows = shown
        .iter()
        .map(|listed| serde_json::to_value(&listed.row))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| HandlerError::Internal(error.to_string()))?;
    let envelope = ReadEnvelope::rows(
        SCHEMA,
        revision,
        coverage,
        rows,
        Page {
            next_cursor,
            total: Some(walk.listed.len() as u64),
            total_basis: if exact {
                TotalBasis::Exact
            } else {
                TotalBasis::AtLeast
            },
        },
        signers_for(&signers, &state)?,
    );
    serde_json::to_value(envelope).map_err(|error| HandlerError::Internal(error.to_string()))
}

/// The answer for a caller that reads nothing: no rows, and nothing more to
/// page.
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

/// The space filter. Only the spaces this read walks are named; anything
/// else is refused rather than read as "no filter".
fn parse_space(space: Option<String>) -> HandlerResult<Option<ItemSpace>> {
    match space.as_deref() {
        None => Ok(None),
        Some("project") => Ok(Some(ItemSpace::Project)),
        Some("bundle") => Ok(Some(ItemSpace::Bundle)),
        Some(other) => Err(typed_refusal(
            "items_list_space_invalid",
            400,
            format!("invalid space '{other}': expected one of project | bundle"),
        )),
    }
}

/// A project named by identity. A path is refused: the read never resolves a
/// location the caller supplies.
fn parse_project(project: &str) -> HandlerResult<ProjectIdentity> {
    project.parse::<ProjectIdentity>().map_err(|_| {
        typed_refusal(
            "items_list_project_not_identity",
            400,
            "project names a project identity (pid:v1:<hex>/<name>), never a path",
        )
    })
}

/// The project this caller's items come from. A seat reads only the project
/// it was sealed to, so a seat naming any other project is refused, as a
/// seat with no project naming one is. A signed key reads a project only
/// when it names one.
fn project_scope(
    state: &AppState,
    ctx: &HandlerContext,
    reader: &ThreadReader,
    seat: bool,
    named: Option<&ProjectIdentity>,
) -> HandlerResult<Option<AdmittedProject>> {
    let identity = if seat {
        match (reader.seat_project(), named) {
            (SeatProjectState::Stated(sealed), named)
                if named.is_none_or(|named| named == sealed) =>
            {
                Some(sealed)
            }
            (_, Some(_)) => {
                return Err(typed_refusal(
                    "no_project_bound",
                    403,
                    "no_project_bound: this seat reads only the project it was opened on",
                ));
            }
            (_, None) => None,
        }
    } else {
        named
    };
    identity
        .map(|identity| admit_project(state, ctx, reader, identity))
        .transpose()
}

/// The first registered checkout of `identity` admitted to the reader's key,
/// with its own pinned directory and the logical project it states for that
/// key. When the caller's own key is the reader's key, the handler admission
/// applies (the operator names any checkout, any other key only one its
/// owner registered). A seat's call may carry its browser session as
/// principal instead; its reader's key is then admitted as a key that is not
/// the operator.
fn admit_project(
    state: &AppState,
    ctx: &HandlerContext,
    reader: &ThreadReader,
    identity: &ProjectIdentity,
) -> HandlerResult<AdmittedProject> {
    let caller_is_reader = key_id(&ctx.fingerprint).is_ok_and(|key| key == reader.key());
    let admitted = ryeos_app::live_project_path::registered_checkout_identities(state)
        .into_iter()
        .filter(|(_, registered)| registered == identity)
        .find_map(|(path, _)| {
            if caller_is_reader {
                ryeos_app::live_project_path::admit_handler_live_path(state, ctx, &path).ok()
            } else {
                ryeos_app::live_project_path::admit_live_project_path(
                    state,
                    reader.key(),
                    false,
                    &path,
                )
                .ok()
            }
        })
        .ok_or_else(|| {
            typed_refusal(
                "no_project_bound",
                403,
                "no_project_bound: no checkout of this project is admitted to this key",
            )
        })?;
    let logical = ryeos_app::project_registry::live_logical_project(
        state,
        reader.key(),
        ctx.caller_grant.as_ref(),
        &ctx.scopes,
        admitted.canonical(),
    );
    let (canonical, directory) = admitted.into_parts();
    Ok(AdmittedProject {
        canonical,
        directory,
        logical,
    })
}

/// Every matching row, in (kind, canonical_ref) order, over the resolution
/// roots. Each kind's refs are enumerated with project candidates judged by
/// the admitted directory, never by a pathname.
fn walk_items(
    state: &AppState,
    project: Option<&AdmittedProject>,
    kind_filter: Option<&str>,
    space_filter: Option<ItemSpace>,
    query: Option<&str>,
    include_shadowed: bool,
    scan_limit: usize,
) -> Walk {
    let logical = match project {
        Some(project) => project.logical.clone(),
        None => ryeos_engine::contracts::unestablished_project(
            &ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
        ),
    };
    let roots = state
        .engine
        .resolution_roots(project.map(|project| project.canonical.clone()), logical);
    let mut kinds = state.engine.kinds.kinds().collect::<Vec<_>>();
    kinds.sort_unstable();

    let mut walk = Walk::default();
    let mut scanned = 0usize;
    'kinds: for kind in kinds {
        if kind_filter.is_some_and(|filter| filter != kind) {
            continue;
        }
        let Some(schema) = state.engine.kinds.get(kind) else {
            continue;
        };
        let enumerated = match project {
            Some(project) => {
                ryeos_engine::item_resolution::enumerate_kind_refs_under_project_authority(
                    &roots,
                    schema,
                    kind,
                    &project.canonical,
                    &project.directory,
                )
            }
            None => ryeos_engine::item_resolution::try_enumerate_kind_refs(&roots, schema, kind),
        };
        let Ok(mut refs) = enumerated else {
            walk.unenumerated_kinds += 1;
            continue;
        };
        refs.sort_by_cached_key(ToString::to_string);
        for item_ref in refs {
            if scanned == scan_limit {
                walk.bounded = true;
                break 'kinds;
            }
            scanned += 1;
            let resolved = match project {
                Some(project) => {
                    ryeos_engine::item_resolution::resolve_item_full_under_project_authority(
                        &roots,
                        schema,
                        &item_ref,
                        &project.canonical,
                        &project.directory,
                    )
                }
                None => ryeos_engine::item_resolution::resolve_item_full(&roots, schema, &item_ref),
            };
            let Ok(resolution) = resolved else {
                walk.unresolved += 1;
                continue;
            };
            if space_filter.is_some_and(|space| space != resolution.winner_space) {
                continue;
            }
            let label = label_for_bare_id(&item_ref.bare_id);
            if let Some(query) = query
                && !item_ref.bare_id.to_lowercase().contains(query)
                && !label.to_lowercase().contains(query)
            {
                continue;
            }
            match list_row(
                state,
                &roots,
                project,
                schema,
                kind,
                &item_ref,
                label,
                &resolution,
                include_shadowed,
            ) {
                Some(listed) => walk.listed.push(listed),
                None => walk.unresolved += 1,
            }
        }
    }
    walk.listed.sort_by(|left, right| {
        (left.row.kind.as_str(), left.row.canonical_ref.as_str())
            .cmp(&(right.row.kind.as_str(), right.row.canonical_ref.as_str()))
    });
    walk
}

/// One row: the trust class judged from the bytes read here, and the name
/// those same bytes give when the item is trusted. `None` when the source
/// cannot be read whole.
#[allow(clippy::too_many_arguments)]
fn list_row(
    state: &AppState,
    roots: &ResolutionRoots,
    project: Option<&AdmittedProject>,
    schema: &KindSchema,
    kind: &str,
    item_ref: &ryeos_engine::canonical_ref::CanonicalRef,
    label: String,
    resolution: &ResolutionResult,
    include_shadowed: bool,
) -> Option<Listed> {
    let spec = schema.spec_for(&resolution.matched_ext);
    let envelope = spec.map(|spec| &spec.signature);
    let raw = read_whole_source(&resolution.winner_path, project)?;
    let trust = classify_trust_of_source(
        &raw,
        envelope,
        &state.engine.trust_store,
        resolution.winner_space,
        kind,
        roots.signer_project(),
    )?;
    let (text, source) = display_name(
        schema.display_name.as_ref(),
        &item_ref.bare_id,
        trust.class == "trusted",
        envelope,
        move || Some(raw),
        |content| {
            let spec = spec?;
            state
                .engine
                .parser_dispatcher
                .dispatch(
                    &spec.parser,
                    content,
                    Some(resolution.winner_path.as_path()),
                    &spec.signature,
                )
                .ok()
        },
    );
    let shadowed = include_shadowed.then(|| {
        resolution
            .shadowed
            .iter()
            .map(|candidate| Shadowed {
                space: candidate.space.as_str(),
                label: candidate.label.clone(),
                path: candidate.path.display().to_string(),
            })
            .collect()
    });
    Some(Listed {
        row: Row {
            canonical_ref: item_ref.to_string(),
            kind: kind.to_owned(),
            bare_id: item_ref.bare_id.clone(),
            namespace: namespace_for_bare_id(&item_ref.bare_id),
            label,
            space: resolution.winner_space.as_str(),
            executable: schema.is_executable(),
            trust: RowTrust {
                class: trust.class,
                reason: trust.reason,
            },
            name: RowName { text, source },
            source_path: resolution.winner_path.display().to_string(),
            shadowed,
        },
        signer: trust.signer,
    })
}

/// The whole UTF-8 item source at `path`. A source under the admitted
/// project is read through its pinned directory, never by reopening the
/// path; any other source, a bundle item, by its own path. A source over the
/// engine's item-source bound reads as absent.
fn read_whole_source(path: &Path, project: Option<&AdmittedProject>) -> Option<String> {
    let limit = ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES;
    let (bytes, size) = match project {
        Some(project) if path.starts_with(&project.canonical) => {
            let relative = path.strip_prefix(&project.canonical).ok()?;
            let file = project
                .directory
                .open_pinned_regular_descendant(relative, false)
                .ok()??;
            let size = file.size().ok()?;
            (file.read_prefix(limit as usize).ok()?, size)
        }
        _ => {
            let file = std::fs::File::open(path).ok()?;
            let size = file.metadata().ok()?.len();
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut std::io::Read::take(file, limit), &mut bytes).ok()?;
            (bytes, size)
        }
    };
    if size > limit || bytes.len() as u64 != size {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// How complete the walk was. A walk bound is named before an enumeration
/// failure, and either before an unresolvable item; each count is a typed
/// fact beside the reason.
fn coverage_of(walk: &Walk, scan_limit: usize) -> Coverage {
    let reason = if walk.bounded {
        Some("items_walk_bound")
    } else if walk.unenumerated_kinds > 0 {
        Some("item_enumeration_failed")
    } else if walk.unresolved > 0 {
        Some("item_unresolvable")
    } else {
        None
    };
    let mut coverage = match reason {
        Some(reason) => Coverage::with_reason(CoverageState::Partial, reason),
        None => Coverage::complete(),
    };
    if walk.bounded {
        coverage = coverage.with_extra("refs_scanned_max", json!(scan_limit));
    }
    if walk.unenumerated_kinds > 0 {
        coverage = coverage.with_extra("unenumerated_kinds", json!(walk.unenumerated_kinds));
    }
    if walk.unresolved > 0 {
        coverage = coverage.with_extra("unresolved", json!(walk.unresolved));
    }
    coverage
}

/// Digest of every matching row with the signer its trust read, so a
/// re-signed item moves the revision even when its row text does not.
fn digest_rows(listed: &[Listed]) -> HandlerResult<String> {
    let material = listed
        .iter()
        .map(|listed| json!({"row": listed.row, "signer": listed.signer}))
        .collect::<Vec<_>>();
    let bytes =
        serde_json::to_vec(&material).map_err(|error| HandlerError::Internal(error.to_string()))?;
    Ok(lillux::sha256_hex(&bytes))
}

fn encode_position(kind: &str, canonical_ref: &str) -> String {
    json!([kind, canonical_ref]).to_string()
}

fn decode_position(position: &str) -> HandlerResult<(String, String)> {
    let invalid = || {
        typed_refusal(
            "items_list_cursor_invalid",
            400,
            "items_list_cursor_invalid: not a cursor for this read; start again without a cursor",
        )
    };
    let (kind, canonical_ref): (String, String) =
        serde_json::from_str(position).map_err(|_| invalid())?;
    if kind.is_empty() || canonical_ref.is_empty() {
        return Err(invalid());
    }
    Ok((kind, canonical_ref))
}

/// The signers side table for the item signers a page names.
fn signers_for(keys: &[String], state: &AppState) -> HandlerResult<BTreeMap<String, SignerEntry>> {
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

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:items/list",
    endpoint: "items.list",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(reader: &str, space: Option<&'static str>, query: Option<&str>) -> String {
        let kind = Some("directive".to_owned());
        let query = query.map(str::to_owned);
        filter_digest(&FilterKey {
            reader: reader.to_owned(),
            kind: &kind,
            space,
            query: &query,
            include_shadowed: false,
            project: None,
        })
        .unwrap()
    }

    #[test]
    fn a_position_round_trips_and_junk_is_refused() {
        let position = encode_position("directive", "directive:a/b");
        assert_eq!(
            decode_position(&position).unwrap(),
            ("directive".to_owned(), "directive:a/b".to_owned())
        );
        for junk in [
            "",
            "[]",
            "[\"\",\"x\"]",
            "[\"k\",\"\"]",
            "{\"a\":1}",
            "[1,2]",
        ] {
            let error = decode_position(junk).unwrap_err();
            assert!(
                matches!(&error, HandlerError::Structured { code, status: 400, .. } if code == "items_list_cursor_invalid"),
                "{junk}: {error:?}"
            );
        }
    }

    #[test]
    fn a_cursor_carries_its_position_only_under_the_filter_it_was_issued_for() {
        let mine = filter("{\"key\":\"fp:a\"}", None, None);
        let theirs = filter("{\"key\":\"fp:b\"}", None, None);
        let cursor = CURSOR.encode(&mine, ORDER, &encode_position("tool", "tool:x"));
        assert_eq!(
            decode_position(&CURSOR.decode(&cursor, &mine, ORDER).unwrap()).unwrap(),
            ("tool".to_owned(), "tool:x".to_owned())
        );
        assert!(CURSOR.decode(&cursor, &theirs, ORDER).is_err());
    }

    #[test]
    fn only_project_and_bundle_are_spaces() {
        assert_eq!(parse_space(None).unwrap(), None);
        assert_eq!(
            parse_space(Some("project".into())).unwrap(),
            Some(ItemSpace::Project)
        );
        assert_eq!(
            parse_space(Some("bundle".into())).unwrap(),
            Some(ItemSpace::Bundle)
        );
        for refused in ["user", "system", "node", "Project"] {
            let error = parse_space(Some(refused.into())).unwrap_err();
            assert!(
                format!("{error:?}").contains("items_list_space_invalid"),
                "{refused}: {error:?}"
            );
        }
    }

    #[test]
    fn a_path_is_never_a_project() {
        let error = parse_project("/home/someone/project").unwrap_err();
        assert!(format!("{error:?}").contains("items_list_project_not_identity"));
    }

    #[test]
    fn the_filter_digest_is_stable_and_moves_with_every_field() {
        let reader = "{\"key\":\"fp:a\"}";
        let base = filter(reader, Some("bundle"), Some("graph"));
        assert_eq!(base, filter(reader, Some("bundle"), Some("graph")));
        assert_ne!(
            base,
            filter("{\"key\":\"fp:b\"}", Some("bundle"), Some("graph"))
        );
        assert_ne!(base, filter(reader, Some("project"), Some("graph")));
        assert_ne!(base, filter(reader, Some("bundle"), Some("tool")));
        assert_ne!(base, filter(reader, None, Some("graph")));
        let kind = Some("directive".to_owned());
        let query = Some("graph".to_owned());
        let shadowed = filter_digest(&FilterKey {
            reader: reader.to_owned(),
            kind: &kind,
            space: Some("bundle"),
            query: &query,
            include_shadowed: true,
            project: None,
        })
        .unwrap();
        assert_ne!(base, shadowed);
    }

    #[test]
    fn coverage_names_the_bound_before_any_other_shortfall() {
        let mut walk = Walk::default();
        assert_eq!(
            coverage_of(&walk, MAX_REFS_SCANNED).state,
            CoverageState::Complete
        );
        walk.unresolved = 2;
        let coverage = coverage_of(&walk, MAX_REFS_SCANNED);
        assert_eq!(coverage.state, CoverageState::Partial);
        assert_eq!(coverage.reason, Some("item_unresolvable"));
        assert_eq!(coverage.extra.get("unresolved"), Some(&json!(2)));
        walk.unenumerated_kinds = 1;
        assert_eq!(
            coverage_of(&walk, MAX_REFS_SCANNED).reason,
            Some("item_enumeration_failed")
        );
        walk.bounded = true;
        let coverage = coverage_of(&walk, MAX_REFS_SCANNED);
        assert_eq!(coverage.reason, Some("items_walk_bound"));
        assert_eq!(
            coverage.extra.get("refs_scanned_max"),
            Some(&json!(MAX_REFS_SCANNED))
        );
    }
}
