//! `ui.ryeos.field.execution` — live bounded occurrence and evidence facts.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use ryeos_api::registry::ServiceDescriptor;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;
use ryeos_app::state_store::{PersistedEventRecord, ThreadArtifactRecord, ThreadResultRecord};
use ryeos_executor::executor::ServiceAvailability;

use super::ui_field::{
    FieldAnchorConformance, FieldArtifactRef, FieldCursor, FieldCursorRequest, FieldEventRef,
    FieldEvidenceRef, FieldExpansionRequest, FieldFactEntity, FieldFactRelation, FieldFactSubject,
    FieldFactsBuilder, FieldManifestVerification, FieldReplay, MAX_FIELD_FACT_ATTRIBUTE_BYTES,
    apply_bounded_expansions,
};

const SERVICE_REF: &str = "service:ui/ryeos-ui/field/execution";
const ENDPOINT: &str = "ui.ryeos.field.execution";
const OCCURRENCE_SERVICE_REF: &str = "service:ui/ryeos-ui/execution/occurrence";
const OCCURRENCE_ENDPOINT: &str = "ui.ryeos.execution.occurrence";
const DEFAULT_MAX_DEPTH: usize = 32;
const MAX_DEPTH: usize = 64;
const DEFAULT_MAX_NODES: usize = 500;
const MAX_NODES: usize = 1_000;
const MAX_CHAINS: usize = 64;
const MAX_EVENTS_PER_THREAD: usize = 2_000;
const MAX_EVENTS_TOTAL: usize = 5_000;
const MAX_EVENT_REPLAY_BYTES: usize = 2 * 1024 * 1024;
const MAX_EVENT_REPLAY_TOTAL_BYTES: usize = 8 * 1024 * 1024;
const MAX_EVENT_THREADS: usize = 32;
const MAX_DETAIL_THREADS: usize = 128;
// The per-thread state reader permits a 6 MiB artifact collection. Cap the
// artifact/result detail assembly before the generic 4 MiB output trim;
// otherwise 128 individually bounded reads can accumulate unbounded detail.
const MAX_DETAIL_ARTIFACT_ITEMS: usize = 1_024;
const MAX_DETAIL_BYTES: usize = 8 * 1024 * 1024;
const MAX_THREAD_FACETS: usize = 32;
const MAX_THREAD_FACET_VALUE_BYTES: usize = 512;
const MAX_INLINE_RESULT_BYTES: usize = 192 * 1024;
const MAX_MANIFEST_VERIFICATIONS: usize = 64;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionRequest {
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    cursor: FieldCursorRequest,
    #[serde(default = "default_max_depth")]
    max_depth: usize,
    #[serde(default = "default_max_nodes")]
    max_nodes: usize,
    #[serde(default)]
    expansions: Vec<FieldExpansionRequest>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OccurrenceRequest {
    thread_id: String,
    occurrence_id: String,
}

const fn default_max_depth() -> usize {
    DEFAULT_MAX_DEPTH
}

const fn default_max_nodes() -> usize {
    DEFAULT_MAX_NODES
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct OccurrenceKey {
    thread_id: String,
    graph_run_id: String,
    step: u32,
    attempt: u32,
    iteration: u32,
}

impl OccurrenceKey {
    fn id(&self) -> String {
        format!(
            "occurrence:{}:{}:{}:{}:{}",
            self.thread_id, self.graph_run_id, self.step, self.attempt, self.iteration
        )
    }
}

#[derive(Debug, Clone)]
struct GraphRunFact {
    thread_id: String,
    graph_run_id: String,
    definition_ref: String,
    effective_definition_digest: String,
    /// `running` until the graph runtime reports its end, `settling` after
    /// that (the daemon may still change the thread's settled result), and a
    /// terminal word only once the daemon-authored thread terminal event for
    /// the owning thread has been seen.
    status: Option<String>,
    /// The graph runtime's own report of how the run ended. It is a
    /// candidate: the daemon can settle the thread differently.
    candidate_status: Option<String>,
    evidence: Vec<FieldEventRef>,
}

impl GraphRunFact {
    /// The graph runtime reported the end of its walk: a still-running run
    /// moves to `settling`; a run the daemon already settled keeps its
    /// terminal status regardless of event arrival order.
    fn settle_candidate(&mut self) {
        if self.status.as_deref() == Some("running") {
            self.status = Some("settling".to_string());
        }
    }
}

/// Run status for a daemon-authored thread terminal event type.
fn graph_run_terminal_status(event_type: &str) -> Option<&'static str> {
    use ryeos_state::event_types as et;
    match event_type {
        et::THREAD_COMPLETED => Some("completed"),
        et::THREAD_FAILED => Some("failed"),
        et::THREAD_CANCELLED => Some("cancelled"),
        et::THREAD_KILLED => Some("killed"),
        et::THREAD_TIMED_OUT => Some("timed_out"),
        et::THREAD_CONTINUED => Some("continued"),
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct OccurrenceFact {
    key: OccurrenceKey,
    definition_ref: String,
    effective_definition_digest: String,
    node: String,
    status: Option<String>,
    evidence: Vec<FieldEventRef>,
}

#[derive(Debug, Clone)]
struct ObservationFact {
    payload: ryeos_runtime::HookObservationRecordedPayload,
    event_refs: Vec<FieldEventRef>,
}

#[derive(Debug, Clone)]
struct HookFailureFact {
    payload: ryeos_runtime::HookFailedPayload,
    event_refs: Vec<FieldEventRef>,
}

#[derive(Debug, Clone)]
struct ProjectObservationFact {
    thread_id: String,
    payload: ryeos_state::ProjectObservationRecordedPayload,
    event_refs: Vec<FieldEventRef>,
}

#[derive(Debug, Clone)]
struct ProviderCallObservationFact {
    thread_id: String,
    payload: ryeos_state::ProviderCallObservationRecordedPayload,
    event_refs: Vec<FieldEventRef>,
}

struct CutTreeScope {
    selected_chain: String,
    included_threads: BTreeSet<String>,
    outside_chains: BTreeSet<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct ThreadTreeSummary {
    parent_thread_id: Option<String>,
    relation: String,
    depth: usize,
    has_children: bool,
    path_count: usize,
    parent_count: usize,
}

/// Which payload fields of a thread event a field fact carries, read from the
/// signed config `config:ryeos/ui/field-event-attributes`. The size cap stays in
/// code: it bounds what any config can make the reader emit.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventAttributePolicy {
    attributes: Vec<String>,
    inline_payload_events: Vec<String>,
}

const EVENT_ATTRIBUTES_CONFIG_REF: &str = "config:ryeos/ui/field-event-attributes";
const EVENT_ATTRIBUTES_CONFIG_PATH: &str = "ryeos/ui/field-event-attributes.yaml";
const MAX_EVENT_ATTRIBUTE_KEYS: usize = 128;
const MAX_EVENT_ATTRIBUTE_KEY_BYTES: usize = 64;
/// Attribute names the reader writes itself; a config cannot list them.
const RESERVED_EVENT_ATTRIBUTES: [&str; 4] = ["event_type", "timestamp", "thread", "payload"];

impl EventAttributePolicy {
    fn from_config(mut value: Value) -> Result<Self, String> {
        if let Some(object) = value.as_object_mut() {
            for envelope in ["category", "version", "description"] {
                object.remove(envelope);
            }
        }
        let policy: Self = serde_json::from_value(value)
            .map_err(|error| format!("{EVENT_ATTRIBUTES_CONFIG_REF} is invalid: {error}"))?;
        if policy.attributes.len() > MAX_EVENT_ATTRIBUTE_KEYS {
            return Err(format!(
                "{EVENT_ATTRIBUTES_CONFIG_REF} lists more than {MAX_EVENT_ATTRIBUTE_KEYS} attributes"
            ));
        }
        let mut seen = BTreeSet::new();
        for key in &policy.attributes {
            if key.is_empty()
                || key.len() > MAX_EVENT_ATTRIBUTE_KEY_BYTES
                || RESERVED_EVENT_ATTRIBUTES.contains(&key.as_str())
                || !seen.insert(key.as_str())
            {
                return Err(format!(
                    "{EVENT_ATTRIBUTES_CONFIG_REF}: attribute `{key}` is empty, too long, \
                     reserved or listed twice"
                ));
            }
        }
        if policy.inline_payload_events.len() > MAX_EVENT_ATTRIBUTE_KEYS
            || policy.inline_payload_events.iter().any(String::is_empty)
        {
            return Err(format!(
                "{EVENT_ATTRIBUTES_CONFIG_REF}: inline_payload_events is too long or has an empty name"
            ));
        }
        Ok(policy)
    }

    fn load(state: &AppState) -> Result<Self> {
        let value = super::ui_attention::load_signed_config(
            state,
            EVENT_ATTRIBUTES_CONFIG_PATH,
            EVENT_ATTRIBUTES_CONFIG_REF,
        )?;
        Ok(Self::from_config(value).map_err(HandlerError::Internal)?)
    }

    #[cfg(test)]
    fn shipped() -> Self {
        let path = ryeos_engine::test_support::workspace_root()
            .join("bundles/ryeos-ui/.ryeos/config/ryeos/ui/field-event-attributes.yaml");
        let value: Value = serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        Self::from_config(value).unwrap()
    }
}

struct ExecutionAssembler {
    event_attributes: EventAttributePolicy,
    builder: FieldFactsBuilder,
    thread_facets: BTreeMap<String, BTreeMap<String, String>>,
    graph_runs: BTreeMap<(String, String), GraphRunFact>,
    occurrences: BTreeMap<OccurrenceKey, OccurrenceFact>,
    observations: BTreeMap<String, ObservationFact>,
    hook_failures: BTreeMap<String, HookFailureFact>,
    project_observations: BTreeMap<String, ProjectObservationFact>,
    provider_call_observations: BTreeMap<String, ProviderCallObservationFact>,
    current_graph: BTreeMap<String, (String, String, String)>,
    /// The graph run that most recently emitted an event on each thread; the
    /// run a daemon thread terminal event settles.
    last_graph_run: BTreeMap<String, String>,
    manifest_verifications: BTreeMap<String, (FieldManifestVerification, Option<String>)>,
}

#[derive(Default)]
struct DetailBudget {
    artifact_items: usize,
    bytes: usize,
}

impl DetailBudget {
    fn admit_artifact(&mut self, encoded_bytes: usize) -> bool {
        let Some(items) = self.artifact_items.checked_add(1) else {
            return false;
        };
        if items > MAX_DETAIL_ARTIFACT_ITEMS || !self.admit_bytes(encoded_bytes) {
            return false;
        }
        self.artifact_items = items;
        true
    }

    fn admit_bytes(&mut self, encoded_bytes: usize) -> bool {
        let Some(bytes) = self.bytes.checked_add(encoded_bytes) else {
            return false;
        };
        if bytes > MAX_DETAIL_BYTES {
            return false;
        }
        self.bytes = bytes;
        true
    }
}

pub async fn handle(params: Value, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    let caller = crate::seat_auth::require_seat_caller(&ctx, &state)?;
    let request: ExecutionRequest = serde_json::from_value(params).map_err(|error| {
        HandlerError::BadRequest(format!("invalid field execution request: {error}"))
    })?;
    let expansions = request.expansions.clone();
    let Some(thread_id) = request
        .thread_id
        .as_deref()
        .map(str::trim)
        .filter(|thread_id| !thread_id.is_empty())
    else {
        if !matches!(request.cursor, FieldCursorRequest::Live) {
            return Err(HandlerError::BadRequest(
                "braid-cut replay requires a selected execution thread".to_string(),
            )
            .into());
        }
        let builder = FieldFactsBuilder::new(
            "execution",
            SERVICE_REF,
            FieldFactSubject {
                kind: "none".to_string(),
                id: "unselected".to_string(),
                definition_ref: None,
                effective_definition_digest: None,
            },
        );
        let mut document = builder.finish()?;
        if !expansions.is_empty() {
            let ui_state =
                crate::state::get_ui_state(&state).context("UI state is not registered")?;
            document = apply_bounded_expansions(document, &expansions, &ui_state, SERVICE_REF)
                .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
        }
        return serde_json::to_value(document).map_err(Into::into);
    };

    crate::thread_authorization::authorize_exact_thread_subjects(
        &ctx,
        &state,
        &caller,
        &[thread_id],
    )?;

    // Materialize enough source-owned candidates for bounded neighborhood
    // expansion before the generic field layer applies its fact/page bounds.
    // The hard source caps remain authoritative.
    let expansion_depth = expansions
        .iter()
        .map(|request| usize::from(request.max_depth))
        .max()
        .unwrap_or_default();
    let expansion_nodes = expansions
        .iter()
        .map(|request| usize::try_from(request.max_entities).unwrap_or(usize::MAX))
        .max()
        .unwrap_or_default();
    let max_depth = request.max_depth.max(expansion_depth).clamp(1, MAX_DEPTH);
    let max_nodes = request.max_nodes.max(expansion_nodes).clamp(1, MAX_NODES);
    let mut tree = state
        .threads
        .execution_tree(thread_id, max_depth, max_nodes)?;
    let reader = crate::thread_authorization::thread_reader(&caller)?;
    let authorized_threads = ryeos_app::thread_tree_read::authorize_execution_tree_subjects(
        &ctx, &state, &reader, &mut tree, thread_id, max_depth, max_nodes,
    )?
    .into_keys()
    .collect::<BTreeSet<_>>();
    // Authorization clears projection-derived facets. Reconstruct only from
    // each member's signed, fixed-anchor event history for live views.
    let facet_incomplete = if matches!(&request.cursor, FieldCursorRequest::Live) {
        restore_signed_tree_facets(&state, &mut tree, thread_id)?
    } else {
        // A current signed head cannot prove the map as of a historical cut.
        true
    };
    let _selected_chain_root_id = tree
        .threads
        .iter()
        .find(|row| row.thread.item.thread_id == thread_id)
        .map(|row| row.thread.item.chain_root_id.clone())
        .ok_or(HandlerError::NotFound)?;
    let mut event_thread_roots = BTreeMap::new();
    for row in &tree.threads {
        event_thread_roots.insert(
            row.thread.item.thread_id.clone(),
            row.thread.item.chain_root_id.clone(),
        );
    }
    let subject = FieldFactSubject {
        kind: "thread".to_string(),
        id: thread_id.to_string(),
        definition_ref: None,
        effective_definition_digest: None,
    };
    let mut assembler = ExecutionAssembler::new(subject, EventAttributePolicy::load(&state)?);
    // Signed subject and positive-edge proofs do not prove that a rebuildable
    // tree projection contains every signed branch. Keep coverage honest even
    // when the bounded projection itself reports no truncation.
    assembler.builder.warn(
        "execution_closure_not_exhaustive",
        "returned execution edges are signed, but absence of other branches is not proven",
    );
    assembler.builder.warn(
        "bounded_execution_event_scope",
        "event replay covers a bounded set of signed-authorized threads; events referencing subjects outside the authorized tree may be omitted",
    );
    assembler.builder.mark_truncated();
    if facet_incomplete {
        assembler.builder.mark_truncated();
        assembler.builder.warn(
            "thread_facets_incomplete",
            "thread facets are omitted where signed history is bounded or the selected cut is historical; an empty map does not prove absence",
        );
    }
    let cas_read = match state.acquire_cas_read() {
        Ok(read) => Some(read),
        Err(error) => {
            assembler.builder.warn(
                "manifest_verifier_unavailable",
                format!("state manifest verification is unavailable: {error:#}"),
            );
            None
        }
    };
    if tree.truncated {
        assembler.builder.mark_truncated();
        assembler.builder.warn(
            "tree_truncated",
            "execution closure reached requested bounds; completeness is not asserted",
        );
    }
    let chain_roots = tree
        .threads
        .iter()
        .map(|row| row.thread.item.chain_root_id.clone())
        .collect::<BTreeSet<_>>();
    if chain_roots.len() > MAX_CHAINS {
        assembler.builder.mark_truncated();
        assembler.builder.warn(
            "chain_limit",
            format!("execution closure exceeded {MAX_CHAINS} chain roots"),
        );
    }
    match request.cursor {
        FieldCursorRequest::Live => {
            assembler.add_tree(&tree, None)?;
            let event_order = prioritized_execution_threads(&event_thread_roots, thread_id, None)?;
            let (events, event_limited) =
                read_execution_scope_events(&state, &event_order, &authorized_threads, None)?;
            if event_limited {
                assembler.builder.warn(
                    "event_limit",
                    "execution event replay is bounded or omits out-of-closure references",
                );
            }
            for event in events {
                assembler.add_event_verified(event, cas_read.as_ref().map(|read| read.cas()))?;
            }

            let detail_thread_ids = tree
                .threads
                .iter()
                .map(|row| row.thread.item.thread_id.as_str())
                .collect::<BTreeSet<_>>();
            assembler.builder.warn(
                "artifact_collection_not_exhaustive",
                "returned artifact records are proved against signed source events, but the projection does not prove that no other artifact events exist",
            );
            let mut detail_budget = DetailBudget::default();
            let mut detail_limited = false;
            'detail: for &thread_id in detail_thread_ids.iter().take(MAX_DETAIL_THREADS) {
                for artifact in state.threads.list_thread_artifacts(thread_id)? {
                    // One state-owned collection is already bounded. Admit
                    // each record before expanding it into field facts; a
                    // refused record and all later details remain undisclosed.
                    if !assembler.add_bounded_artifact(&mut detail_budget, thread_id, artifact)? {
                        detail_limited = true;
                        break 'detail;
                    }
                }
                let chain_root_id = event_thread_roots
                    .get(thread_id)
                    .expect("detail thread identity came from the authorized execution closure");
                let status = tree
                    .threads
                    .iter()
                    .find(|row| row.thread.item.thread_id == thread_id)
                    .map(|row| row.thread.item.status.as_str())
                    .expect("detail thread identity came from the execution closure");
                if let Some(result) = state.state_store.get_thread_result_authoritative(
                    chain_root_id,
                    thread_id,
                    status,
                )? && !assembler.add_bounded_result(
                    &mut detail_budget,
                    status,
                    thread_id,
                    result,
                )? {
                    detail_limited = true;
                    break 'detail;
                }
            }
            if detail_limited {
                assembler.mark_detail_limited();
            }
            if detail_thread_ids.len() > MAX_DETAIL_THREADS {
                assembler.builder.mark_truncated();
                assembler.builder.warn(
                    "detail_thread_limit",
                    format!(
                        "artifact/result detail is limited to {MAX_DETAIL_THREADS} closure threads"
                    ),
                );
            }
        }
        FieldCursorRequest::BraidCut { anchor } => {
            if !chain_roots.contains(&anchor.chain_root_id) {
                return Err(HandlerError::BadRequest(
                    "braid-cut anchor chain is outside the authorized execution closure"
                        .to_string(),
                )
                .into());
            }
            let through = i64::try_from(anchor.chain_seq).map_err(|_| {
                HandlerError::BadRequest("braid-cut sequence exceeds storage range".to_string())
            })?;
            let navigation = state
                .state_store
                .chain_event_navigation(&anchor.chain_root_id, through)?;
            let Some(current_candidate) = navigation.current.as_ref() else {
                return Err(HandlerError::BadRequest(
                    "braid-cut anchor event does not exist".to_string(),
                )
                .into());
            };
            let current = state
                .state_store
                .authenticate_execution_event_refs(
                    &anchor.chain_root_id,
                    std::slice::from_ref(current_candidate),
                )?
                .pop()
                .expect("one navigation candidate has one signed proof");
            if !authorized_threads.contains(&current.thread_id) {
                return Err(HandlerError::NotFound.into());
            }
            if current.event_hash != anchor.event_hash {
                return Err(HandlerError::BadRequest(
                    "braid-cut anchor hash does not match durable chain history".to_string(),
                )
                .into());
            }
            let event_order = prioritized_execution_threads(
                &event_thread_roots,
                &current.thread_id,
                Some(&anchor.chain_root_id),
            )?;
            let (safe_events, event_limited) = read_execution_scope_events(
                &state,
                &event_order,
                &authorized_threads,
                Some(through),
            )?;
            if event_limited {
                assembler.builder.warn(
                    "event_limit",
                    "selected braid replay is bounded or omits out-of-closure references",
                );
            }
            if !contains_cut_anchor(&safe_events, through, &anchor.event_hash) {
                return Err(HandlerError::BadRequest(
                    "braid-cut anchor is not representable in the bounded authorized evidence"
                        .to_string(),
                )
                .into());
            }
            let included_threads = safe_events
                .iter()
                .map(|event| event.thread_id.clone())
                .collect::<BTreeSet<_>>();
            let outside_chains = chain_roots
                .iter()
                .filter(|chain| *chain != &anchor.chain_root_id)
                .cloned()
                .collect::<BTreeSet<_>>();
            let outside_cut = outside_chains.iter().cloned().collect::<Vec<_>>();
            assembler.builder.set_cursor(
                FieldCursor::BraidCut {
                    anchor: anchor.clone(),
                    through_chain_seq: anchor.chain_seq,
                    outside_cut,
                },
                Some(FieldReplay {
                    capability: "bounded_authorized_anchor_only".to_string(),
                    previous: None,
                    next: None,
                    live_head: None,
                }),
            );
            assembler.add_tree(
                &tree,
                Some(&CutTreeScope {
                    selected_chain: anchor.chain_root_id,
                    included_threads,
                    outside_chains,
                }),
            )?;
            for event in safe_events {
                assembler.add_event_verified(event, cas_read.as_ref().map(|read| read.cas()))?;
            }
        }
    }

    let mut document = assembler.finish()?;
    if !expansions.is_empty() {
        let ui_state = crate::state::get_ui_state(&state).context("UI state is not registered")?;
        document = apply_bounded_expansions(document, &expansions, &ui_state, SERVICE_REF)
            .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    }
    serde_json::to_value(document).map_err(Into::into)
}

fn contains_cut_anchor(events: &[PersistedEventRecord], chain_seq: i64, event_hash: &str) -> bool {
    events.iter().any(|event| {
        event.chain_seq == chain_seq && event.event_hash.as_deref() == Some(event_hash)
    })
}

fn prioritized_execution_threads(
    thread_roots: &BTreeMap<String, String>,
    priority_thread_id: &str,
    only_chain_root: Option<&str>,
) -> Result<Vec<(String, String)>> {
    let priority_root = thread_roots
        .get(priority_thread_id)
        .ok_or(HandlerError::NotFound)?;
    if only_chain_root.is_some_and(|root| root != priority_root.as_str()) {
        return Err(HandlerError::NotFound.into());
    }
    let mut ordered = vec![(priority_root.clone(), priority_thread_id.to_string())];
    ordered.extend(
        thread_roots
            .iter()
            .filter(|(id, root)| {
                id.as_str() != priority_thread_id
                    && only_chain_root.is_none_or(|chain| root.as_str() == chain)
            })
            .map(|(id, root)| (root.clone(), id.clone())),
    );
    Ok(ordered)
}

/// Restore complete facet maps from exact, signed-authorized tree members.
/// The pager is newest-first, so the first set for a key wins. A bounded walk
/// cannot prove absence; never publish its partial map.
fn restore_signed_tree_facets(
    state: &AppState,
    tree: &mut ryeos_app::thread_lifecycle::ExecutionTreeResult,
    selected_thread_id: &str,
) -> Result<bool> {
    let mut roots = BTreeMap::new();
    for row in &tree.threads {
        let thread_id = &row.thread.item.thread_id;
        let chain_root_id = &row.thread.item.chain_root_id;
        if roots
            .insert(thread_id.clone(), chain_root_id.clone())
            .is_some_and(|previous| previous.as_str() != chain_root_id.as_str())
        {
            bail!("authorized execution tree has divergent thread root identity");
        }
    }
    // The selected subject must not be starved behind lexical siblings when
    // the independent facet-history budget is exhausted.
    let identities = prioritized_execution_threads(&roots, selected_thread_id, None)?;
    let budgets = super::ui_threads::inspection_policy(state)?;
    let mut pages_left = budgets.max_facet_pages_total;
    let mut complete = BTreeMap::new();
    let mut incomplete = false;
    for (chain_root_id, thread_id) in identities {
        if pages_left == 0 {
            incomplete = true;
            continue;
        }
        let anchor = state
            .state_store
            .capture_thread_event_read_anchor(&chain_root_id, &thread_id)?
            .ok_or_else(|| anyhow::anyhow!("authorized thread has no signed event anchor"))?;
        let mut progress = None;
        let mut facets = BTreeMap::new();
        let mut exhausted = false;
        for _ in 0..budgets.max_facet_pages_per_thread {
            if pages_left == 0 {
                break;
            }
            pages_left -= 1;
            let page = state.state_store.read_thread_event_page(
                &anchor,
                progress.as_ref(),
                u64::from(budgets.max_facet_page_events),
                budgets.max_facet_page_bytes,
            )?;
            if page.events.is_empty() && page.progress.is_some() {
                bail!("signed thread facet history made no progress");
            }
            for (_, event) in page.events {
                // The projection's facet state is derived only from indexed
                // (Durable) events. A Journal event with the same type is
                // retained testimony, not a facet-state mutation.
                if event.event_type == ryeos_state::event_types::THREAD_FACET_SET
                    && event.durability.is_projection_indexed()
                {
                    fold_signed_facet(&mut facets, &event.payload)?;
                }
            }
            match page.progress {
                Some(next) => progress = Some(next),
                None => {
                    exhausted = true;
                    break;
                }
            }
        }
        if exhausted {
            complete.insert(thread_id, facets);
        } else {
            incomplete = true;
        }
    }
    for row in &mut tree.threads {
        if let Some(facets) = complete.get(&row.thread.item.thread_id) {
            row.thread.facets = facets.clone();
        }
    }
    Ok(incomplete)
}

pub(super) fn fold_signed_facet(
    facets: &mut BTreeMap<String, String>,
    payload: &Value,
) -> Result<()> {
    let key = payload
        .get("key")
        .and_then(Value::as_str)
        .filter(|key| !key.is_empty())
        .ok_or_else(|| anyhow::anyhow!("signed thread facet event has invalid key"))?;
    let value = payload
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("signed thread facet event has invalid value"))?;
    facets
        .entry(key.to_string())
        .or_insert_with(|| value.to_string());
    Ok(())
}

/// Projection rows locate one bounded page per signed-authorized thread; only
/// fixed-anchor CAS-authenticated records can reach the Field assembler. The
/// caller orders its priority thread first, so shared limits cannot starve a
/// selected thread or cut anchor behind unrelated siblings. There is no
/// cross-chain temporal order: the final sort is presentation-only.
fn read_execution_scope_events(
    state: &AppState,
    ordered_threads: &[(String, String)],
    authorized_threads: &BTreeSet<String>,
    through_chain_seq: Option<i64>,
) -> Result<(Vec<PersistedEventRecord>, bool)> {
    let mut events = Vec::new();
    let mut budget = ExecutionReplayBudget::default();
    let mut limited = ordered_threads.len() > MAX_EVENT_THREADS;
    for (chain_root_id, thread_id) in ordered_threads.iter().take(MAX_EVENT_THREADS) {
        let remaining_events = budget.remaining_events();
        // Reserve a complete per-thread page allowance. Passing a tiny
        // positive remainder could turn honest truncation into a query error
        // when that thread's first valid event cannot fit.
        if remaining_events == 0 || budget.remaining_bytes() < MAX_EVENT_REPLAY_BYTES {
            limited = true;
            break;
        }
        let limit = remaining_events.min(MAX_EVENTS_PER_THREAD);
        let max_bytes = MAX_EVENT_REPLAY_BYTES;
        let page = state.state_store.recent_thread_events(
            chain_root_id,
            thread_id,
            through_chain_seq,
            limit,
            max_bytes,
        )?;
        let page_bytes = serde_json::to_vec(&page.events)?.len();
        budget.charge(page.events.len(), page_bytes)?;
        limited |= page.has_more;
        let authenticated = state
            .state_store
            .authenticate_execution_event_candidates(chain_root_id, &page.events)?;
        for event in authenticated {
            if event.chain_root_id != *chain_root_id || event.thread_id != *thread_id {
                return Err(HandlerError::NotFound.into());
            }
            if require_execution_event_scope(&event, authorized_threads).is_err() {
                limited = true;
                continue;
            }
            events.push(event);
        }
    }
    sort_execution_scope_events(&mut events);
    Ok((events, limited))
}

#[derive(Default)]
struct ExecutionReplayBudget {
    examined_events: usize,
    encoded_bytes: usize,
}

impl ExecutionReplayBudget {
    fn remaining_events(&self) -> usize {
        MAX_EVENTS_TOTAL.saturating_sub(self.examined_events)
    }

    fn remaining_bytes(&self) -> usize {
        MAX_EVENT_REPLAY_TOTAL_BYTES.saturating_sub(self.encoded_bytes)
    }

    fn charge(&mut self, examined_events: usize, encoded_bytes: usize) -> Result<()> {
        self.examined_events = self
            .examined_events
            .checked_add(examined_events)
            .ok_or_else(|| anyhow::anyhow!("execution event replay item count overflow"))?;
        self.encoded_bytes = self
            .encoded_bytes
            .checked_add(encoded_bytes)
            .ok_or_else(|| anyhow::anyhow!("execution event replay byte count overflow"))?;
        if self.examined_events > MAX_EVENTS_TOTAL
            || self.encoded_bytes > MAX_EVENT_REPLAY_TOTAL_BYTES
        {
            bail!("execution event replay exceeded its aggregate bound");
        }
        Ok(())
    }
}

fn sort_execution_scope_events(events: &mut [PersistedEventRecord]) {
    events.sort_by(|left, right| {
        left.chain_root_id
            .cmp(&right.chain_root_id)
            .then_with(|| left.chain_seq.cmp(&right.chain_seq))
    });
}

/// Resolve one exact occurrence from the already-authorized execution field.
/// This deliberately reuses the field assembler instead of creating a second
/// execution/evidence owner. The selected id is accepted only when the field
/// emitted it as an occurrence inside the caller's exact thread closure.
pub async fn handle_occurrence(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    crate::seat_auth::require_seat_caller(&ctx, &state)?;
    let request: OccurrenceRequest = serde_json::from_value(params).map_err(|error| {
        HandlerError::BadRequest(format!("invalid execution occurrence request: {error}"))
    })?;
    let thread_id = request.thread_id.trim();
    let occurrence_id = request.occurrence_id.trim();
    if thread_id.is_empty() || occurrence_id.is_empty() {
        return Err(HandlerError::BadRequest(
            "thread_id and occurrence_id are required".to_string(),
        )
        .into());
    }
    let document: super::ui_field::FieldFactsDocument = serde_json::from_value(
        handle(
            json!({
                "thread_id": thread_id,
                "max_depth": DEFAULT_MAX_DEPTH,
                "max_nodes": DEFAULT_MAX_NODES,
            }),
            ctx,
            state,
        )
        .await?,
    )
    .context("decode assembled execution field")?;
    project_occurrence(document, occurrence_id)
}

fn project_occurrence(
    document: super::ui_field::FieldFactsDocument,
    occurrence_id: &str,
) -> Result<Value> {
    let Some(occurrence) = document
        .entities
        .iter()
        .find(|entity| entity.id == occurrence_id && entity.kind == "occurrence")
        .cloned()
    else {
        let detail = if document.truncated {
            "selected occurrence was not present in the bounded, truncated execution coverage"
        } else if !document.warnings.is_empty() {
            "selected occurrence was not present in execution coverage carrying warnings"
        } else {
            "selected occurrence is not present in the authorized execution"
        };
        return Err(HandlerError::Conflict(detail.to_string()).into());
    };
    let relations = document
        .relations
        .iter()
        .filter(|relation| {
            relation.source_id == occurrence_id || relation.target_id == occurrence_id
        })
        .cloned()
        .collect::<Vec<_>>();
    // Structural containment and definition edges explain where the occurrence
    // sits, but they are not retained evidence for it. Keep every adjacent
    // edge in `relations` while limiting the evidence collection to facts that
    // directly evidence, observe, or were produced by this exact occurrence.
    let evidence_ids = relations
        .iter()
        .filter(|relation| {
            matches!(
                relation.kind.as_str(),
                "evidenced_by" | "observes" | "produced"
            )
        })
        .flat_map(|relation| [&relation.source_id, &relation.target_id])
        .filter(|id| id.as_str() != occurrence_id)
        .cloned()
        .collect::<BTreeSet<_>>();
    let evidence = document
        .entities
        .iter()
        .filter(|entity| evidence_ids.contains(&entity.id))
        .cloned()
        .collect::<Vec<_>>();
    Ok(json!({
        "schema_version": "ryeos.ui.execution.occurrence.v1",
        "subject": document.subject,
        "cursor": document.cursor,
        "occurrence": [occurrence],
        "evidence": evidence,
        "relations": relations,
        "coverage": [{
            "state": if document.truncated { "truncated" } else if !document.warnings.is_empty() { "warnings" } else { "complete" },
            "truncated": document.truncated,
            "warning_count": document.warnings.len(),
            "warnings": document.warnings,
        }],
    }))
}

fn include_tree_row(
    row: &ryeos_app::thread_lifecycle::ExecutionTreeView,
    cut: Option<&CutTreeScope>,
) -> bool {
    let Some(cut) = cut else {
        return true;
    };
    if cut.outside_chains.contains(&row.thread.item.chain_root_id) {
        return true;
    }
    row.thread.item.chain_root_id == cut.selected_chain
        && cut.included_threads.contains(&row.thread.item.thread_id)
}

fn summarize_tree_positions<'a>(
    positions: impl IntoIterator<Item = &'a ryeos_app::thread_lifecycle::ExecutionTreePosition>,
) -> ThreadTreeSummary {
    let mut canonical = None;
    let mut has_children = false;
    let mut path_count = 0usize;
    let mut parents = BTreeSet::new();
    for position in positions {
        path_count += 1;
        has_children |= position.has_children;
        if let Some(parent) = position.parent_thread_id.as_deref() {
            parents.insert(parent);
        }
        if canonical.is_none_or(|current| tree_position_cmp(position, current).is_lt()) {
            canonical = Some(position);
        }
    }
    let canonical = canonical.expect("an execution thread has at least one structural path");
    ThreadTreeSummary {
        parent_thread_id: canonical.parent_thread_id.clone(),
        relation: canonical.relation.clone(),
        depth: canonical.depth,
        has_children,
        path_count,
        parent_count: parents.len(),
    }
}

fn tree_position_cmp(
    left: &ryeos_app::thread_lifecycle::ExecutionTreePosition,
    right: &ryeos_app::thread_lifecycle::ExecutionTreePosition,
) -> std::cmp::Ordering {
    left.depth
        .cmp(&right.depth)
        .then_with(|| left.parent_thread_id.cmp(&right.parent_thread_id))
        .then_with(|| left.relation.cmp(&right.relation))
}

impl ExecutionAssembler {
    fn new(subject: FieldFactSubject, event_attributes: EventAttributePolicy) -> Self {
        Self {
            event_attributes,
            builder: FieldFactsBuilder::new("execution", SERVICE_REF, subject),
            thread_facets: BTreeMap::new(),
            graph_runs: BTreeMap::new(),
            occurrences: BTreeMap::new(),
            observations: BTreeMap::new(),
            hook_failures: BTreeMap::new(),
            project_observations: BTreeMap::new(),
            provider_call_observations: BTreeMap::new(),
            current_graph: BTreeMap::new(),
            last_graph_run: BTreeMap::new(),
            manifest_verifications: BTreeMap::new(),
        }
    }

    fn add_bounded_artifact(
        &mut self,
        budget: &mut DetailBudget,
        thread_id: &str,
        artifact: ThreadArtifactRecord,
    ) -> Result<bool> {
        if !budget.admit_artifact(serde_json::to_vec(&artifact)?.len()) {
            return Ok(false);
        }
        self.add_artifact(thread_id, artifact)?;
        Ok(true)
    }

    fn add_bounded_result(
        &mut self,
        budget: &mut DetailBudget,
        status: &str,
        thread_id: &str,
        result: ThreadResultRecord,
    ) -> Result<bool> {
        if !budget.admit_bytes(serde_json::to_vec(&result)?.len()) {
            return Ok(false);
        }
        self.add_result(status, thread_id, result)?;
        Ok(true)
    }

    fn mark_detail_limited(&mut self) {
        self.builder.mark_truncated();
        self.builder.warn(
            "execution_detail_limit",
            format!(
                "execution detail exceeded {MAX_DETAIL_ARTIFACT_ITEMS} artifact records or {MAX_DETAIL_BYTES} encoded bytes"
            ),
        );
    }

    fn add_tree(
        &mut self,
        tree: &ryeos_app::thread_lifecycle::ExecutionTreeResult,
        cut: Option<&CutTreeScope>,
    ) -> Result<()> {
        let included = tree
            .threads
            .iter()
            .filter(|row| include_tree_row(row, cut))
            .map(|row| row.thread.item.thread_id.as_str())
            .collect::<BTreeSet<_>>();
        let mut rows_by_thread =
            BTreeMap::<&str, Vec<&ryeos_app::thread_lifecycle::ExecutionTreeView>>::new();
        for row in tree
            .threads
            .iter()
            .filter(|row| included.contains(row.thread.item.thread_id.as_str()))
        {
            rows_by_thread
                .entry(row.thread.item.thread_id.as_str())
                .or_default()
                .push(row);
        }
        for (thread_id, rows) in rows_by_thread {
            let row = rows
                .first()
                .copied()
                .expect("grouped execution thread has at least one path");
            let representative =
                serde_json::to_value(&row.thread).context("serialize execution thread snapshot")?;
            for duplicate in rows.iter().skip(1) {
                if serde_json::to_value(&duplicate.thread)
                    .context("serialize duplicate execution thread snapshot")?
                    != representative
                {
                    bail!("execution thread `{thread_id}` has divergent live snapshots");
                }
            }
            let tree_summary = summarize_tree_positions(rows.iter().map(|row| &row.tree));
            let mut facets = BTreeMap::new();
            for (key, value) in row.thread.facets.iter().take(MAX_THREAD_FACETS) {
                if value.len() <= MAX_THREAD_FACET_VALUE_BYTES {
                    facets.insert(key.clone(), value.clone());
                } else {
                    self.builder.mark_truncated();
                    self.builder.warn(
                        "facet_value_omitted",
                        format!(
                            "thread `{}` has an oversized facet value",
                            row.thread.item.thread_id
                        ),
                    );
                }
            }
            if row.thread.facets.len() > MAX_THREAD_FACETS {
                self.builder.mark_truncated();
                self.builder.warn(
                    "facet_limit",
                    format!(
                        "thread `{}` exceeds {MAX_THREAD_FACETS} facets",
                        row.thread.item.thread_id
                    ),
                );
            }
            self.thread_facets
                .insert(row.thread.item.thread_id.clone(), facets.clone());
            let id = format!("thread:{}", row.thread.item.thread_id);
            let outside_cut =
                cut.is_some_and(|cut| cut.outside_chains.contains(&row.thread.item.chain_root_id));
            let status = if outside_cut {
                Some("outside_cut".to_string())
            } else if cut.is_some() {
                None
            } else {
                Some(row.thread.item.status.clone())
            };
            self.builder.add_entity(FieldFactEntity {
                id: id.clone(),
                kind: "thread".to_string(),
                label: row.thread.item.item_ref.clone(),
                parent_id: tree_summary
                    .parent_thread_id
                    .as_ref()
                    .map(|parent| format!("thread:{parent}")),
                status,
                canonical_ref: Some(row.thread.item.item_ref.clone()),
                source_content_digest: None,
                effective_definition_digest: None,
                admitted_launch_capsule_hash: row.thread.item.admitted_launch_capsule_hash.clone(),
                event_ref: None,
                artifact_ref: None,
                attributes: json!({
                    "thread": {"id": row.thread.item.thread_id, "facets": facets},
                    "chain_root_id": row.thread.item.chain_root_id,
                    "kind": row.thread.item.kind,
                    "launch_mode": row.thread.item.launch_mode,
                    "created_at": row.thread.item.created_at,
                    "updated_at": row.thread.item.updated_at,
                    "tree": {
                        "depth": tree_summary.depth,
                        "has_children": tree_summary.has_children,
                        "relation": tree_summary.relation,
                        "path_count": tree_summary.path_count,
                        "parent_count": tree_summary.parent_count,
                    },
                    "follow": row.thread.follow,
                    "temporal_scope": if cut.is_some() { "cut_context" } else { "live" },
                    "outside_cut": outside_cut,
                }),
                provenance: self.builder.provenance(vec![FieldEvidenceRef::Thread {
                    thread_id: row.thread.item.thread_id.clone(),
                }]),
            })?;
            for path in rows {
                if let Some(parent) = path.tree.parent_thread_id.as_deref()
                    && included.contains(parent)
                {
                    self.builder.add_relation(FieldFactRelation {
                        id: format!(
                            "execution-tree:{}:{parent}:{}",
                            path.tree.relation, path.thread.item.thread_id
                        ),
                        kind: path.tree.relation.clone(),
                        source_id: format!("thread:{parent}"),
                        target_id: id.clone(),
                        status: None,
                        directed: true,
                        attributes: json!({"follow": path.thread.follow}),
                        provenance: self.builder.provenance(vec![FieldEvidenceRef::Thread {
                            thread_id: path.thread.item.thread_id.clone(),
                        }]),
                    })?;
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn add_event(&mut self, event: PersistedEventRecord) -> Result<()> {
        self.add_event_verified(event, None)
    }

    fn add_event_verified(
        &mut self,
        event: PersistedEventRecord,
        cas: Option<&lillux::CasStore>,
    ) -> Result<()> {
        let event_ref = field_event_ref(&event)?;
        let event_id = event_entity_id(&event_ref);
        let thread_context = self.thread_context(&event.thread_id);
        let mut attributes = bounded_event_attributes(&event, &self.event_attributes)?;
        attributes
            .as_object_mut()
            .expect("event attributes are an object")
            .insert("thread".to_string(), thread_context);

        if let Some(status) = graph_run_terminal_status(&event.event_type)
            && let Some(run_id) = self.last_graph_run.get(&event.thread_id)
            && let Some(run) = self
                .graph_runs
                .get_mut(&(event.thread_id.clone(), run_id.clone()))
        {
            // A thread executes one graph run; when it has held several,
            // only the run that emitted last settles with the thread.
            if matches!(run.status.as_deref(), Some("running" | "settling")) {
                run.status = Some(status.to_string());
            }
        }

        let graph_identity =
            match event_graph_identity(&event, self.current_graph.get(&event.thread_id)) {
                Ok(identity) => identity,
                Err(error) => {
                    let message = format!(
                        "event {} in chain {} has malformed graph identity: {error:#}",
                        event.chain_seq, event.chain_root_id
                    );
                    self.builder.warn("malformed_graph_identity", &message);
                    attributes
                        .as_object_mut()
                        .expect("event attributes are an object")
                        .insert("graph_identity_error".to_string(), json!(message));
                    if event.event_type == ryeos_state::event_types::GRAPH_COMPLETED {
                        self.current_graph.remove(&event.thread_id);
                    }
                    None
                }
            };
        if let Some((graph_run_id, definition_ref, effective_definition_digest)) =
            graph_identity.as_ref()
        {
            self.current_graph.insert(
                event.thread_id.clone(),
                (
                    graph_run_id.clone(),
                    definition_ref.clone(),
                    effective_definition_digest.clone(),
                ),
            );
            self.record_graph_event(
                &event,
                &event_ref,
                graph_run_id,
                definition_ref,
                effective_definition_digest,
            )?;
            if event.event_type == ryeos_state::event_types::GRAPH_COMPLETED {
                self.current_graph.remove(&event.thread_id);
            }
        }

        if event.event_type == ryeos_state::event_types::MILESTONE
            && event.payload.get("kind").and_then(Value::as_str) == Some("state_anchor")
        {
            let payload = event.payload.get("payload").cloned().unwrap_or(Value::Null);
            let (conformance, verification, verification_error) =
                self.anchor_status_cached(&event, cas);
            let attrs = attributes.as_object_mut().expect("checked object");
            attrs.insert("anchor_conformance".to_string(), json!(conformance));
            attrs.insert("manifest_verification".to_string(), json!(verification));
            if let Some(error) = verification_error.as_deref() {
                attrs.insert("manifest_verification_error".to_string(), json!(error));
            }
            if conformance == FieldAnchorConformance::Contract {
                let anchor_id = format!(
                    "anchor:{}:{}:{}",
                    event_ref.chain_root_id, event_ref.chain_seq, event_ref.event_hash
                );
                self.builder.add_entity(FieldFactEntity {
                    id: anchor_id.clone(),
                    kind: "state_anchor".to_string(),
                    label: payload
                        .get("label")
                        .and_then(Value::as_str)
                        .unwrap_or("state anchor")
                        .to_string(),
                    parent_id: None,
                    status: Some("recorded".to_string()),
                    canonical_ref: None,
                    source_content_digest: None,
                    effective_definition_digest: graph_identity
                        .as_ref()
                        .map(|identity| identity.2.clone()),
                    admitted_launch_capsule_hash: None,
                    event_ref: Some(event_ref.clone()),
                    artifact_ref: None,
                    attributes: json!({
                        "thread": self.thread_context(&event.thread_id),
                        "anchor": payload,
                        "anchor_conformance": conformance,
                        "manifest_verification": verification,
                        "manifest_verification_error": verification_error,
                    }),
                    provenance: self.builder.provenance(vec![FieldEvidenceRef::Event {
                        event: event_ref.clone(),
                    }]),
                })?;
                self.builder.add_relation(FieldFactRelation {
                    id: format!("records-anchor:{event_id}:{anchor_id}"),
                    kind: "records".to_string(),
                    source_id: event_id.clone(),
                    target_id: anchor_id,
                    status: None,
                    directed: true,
                    attributes: json!({}),
                    provenance: self.builder.provenance(vec![FieldEvidenceRef::Event {
                        event: event_ref.clone(),
                    }]),
                })?;
            }
        }

        self.builder.add_entity(FieldFactEntity {
            id: event_id.clone(),
            kind: "event".to_string(),
            label: event.event_type.clone(),
            parent_id: Some(format!("thread:{}", event.thread_id)),
            status: event
                .payload
                .get("status")
                .and_then(Value::as_str)
                .map(str::to_string),
            canonical_ref: None,
            source_content_digest: None,
            effective_definition_digest: graph_identity.as_ref().map(|identity| identity.2.clone()),
            admitted_launch_capsule_hash: None,
            event_ref: Some(event_ref.clone()),
            artifact_ref: None,
            attributes,
            provenance: self.builder.provenance(vec![FieldEvidenceRef::Event {
                event: event_ref.clone(),
            }]),
        })?;

        if event.event_type == ryeos_state::event_types::MILESTONE
            && let Some(kind) = event.payload.get("kind").and_then(Value::as_str)
            && let Some(payload) = event.payload.get("payload")
        {
            add_observation_attachments(&mut self.builder, &event_id, kind, payload)?;
        }

        if let Some((graph_run_id, _, _)) = graph_identity.as_ref()
            && let Some(step) = event.payload.get("step").and_then(Value::as_u64)
            && let Ok(step) = u32::try_from(step)
        {
            let attempt = bounded_u32(&event.payload, "attempt").unwrap_or(0);
            let iteration = bounded_u32(&event.payload, "iteration").unwrap_or(0);
            let occurrence = OccurrenceKey {
                thread_id: event.thread_id.clone(),
                graph_run_id: graph_run_id.clone(),
                step,
                attempt,
                iteration,
            };
            self.builder.add_relation(FieldFactRelation {
                id: format!("occurrence-evidence:{}:{event_id}", occurrence.id()),
                kind: "evidenced_by".to_string(),
                source_id: occurrence.id(),
                target_id: event_id.clone(),
                status: None,
                directed: true,
                attributes: json!({}),
                provenance: self.builder.provenance(vec![FieldEvidenceRef::Event {
                    event: event_ref.clone(),
                }]),
            })?;
        }

        match event.event_type.as_str() {
            ryeos_state::event_types::PROVIDER_CALL_OBSERVATION_RECORDED => {
                let payload: ryeos_state::ProviderCallObservationRecordedPayload =
                    match serde_json::from_value(event.payload.clone()) {
                        Ok(payload) => payload,
                        Err(error) => {
                            self.builder.warn(
                                "malformed_provider_call_observation",
                                format!(
                                    "durable provider-call observation at {}:{} was not projected: {error}",
                                    event_ref.chain_root_id, event_ref.chain_seq
                                ),
                            );
                            return Ok(());
                        }
                    };
                if let Err(error) =
                    payload.validate_for_subject(&event.chain_root_id, &event.thread_id)
                {
                    self.builder.warn(
                        "malformed_provider_call_observation",
                        format!(
                            "durable provider-call observation at {}:{} was not projected: {error:#}",
                            event_ref.chain_root_id, event_ref.chain_seq
                        ),
                    );
                    return Ok(());
                }
                match self
                    .provider_call_observations
                    .get_mut(&payload.observation_id)
                {
                    Some(existing)
                        if existing.thread_id == event.thread_id && existing.payload == payload =>
                    {
                        existing.event_refs.push(event_ref);
                    }
                    Some(_) => bail!(
                        "provider-call observation `{}` has divergent durable duplicates",
                        payload.observation_id
                    ),
                    None => {
                        self.provider_call_observations.insert(
                            payload.observation_id.clone(),
                            ProviderCallObservationFact {
                                thread_id: event.thread_id.clone(),
                                payload,
                                event_refs: vec![event_ref],
                            },
                        );
                    }
                }
            }
            ryeos_state::event_types::PROJECT_OBSERVATION_RECORDED => {
                let payload: ryeos_state::ProjectObservationRecordedPayload =
                    match serde_json::from_value(event.payload.clone()) {
                        Ok(payload) => payload,
                        Err(error) => {
                            self.builder.warn(
                                "malformed_project_observation",
                                format!(
                                    "durable project observation at {}:{} was not projected: {error}",
                                    event_ref.chain_root_id, event_ref.chain_seq
                                ),
                            );
                            return Ok(());
                        }
                    };
                if let Err(error) = payload.validate_for_chain(&event.chain_root_id) {
                    self.builder.warn(
                        "malformed_project_observation",
                        format!(
                            "durable project observation at {}:{} was not projected: {error:#}",
                            event_ref.chain_root_id, event_ref.chain_seq
                        ),
                    );
                    return Ok(());
                }
                self.record_project_observation_occurrence(&event.thread_id, &payload, &event_ref)?;
                match self.project_observations.get_mut(&payload.observation_id) {
                    Some(existing) if existing.payload == payload => {
                        existing.event_refs.push(event_ref);
                    }
                    Some(_) => bail!(
                        "project observation `{}` has divergent durable duplicates",
                        payload.observation_id
                    ),
                    None => {
                        self.project_observations.insert(
                            payload.observation_id.clone(),
                            ProjectObservationFact {
                                thread_id: event.thread_id.clone(),
                                payload,
                                event_refs: vec![event_ref],
                            },
                        );
                    }
                }
            }
            ryeos_state::event_types::HOOK_OBSERVATION_RECORDED => {
                let payload: ryeos_runtime::HookObservationRecordedPayload =
                    match serde_json::from_value(event.payload.clone()) {
                        Ok(payload) => payload,
                        Err(error) => {
                            self.builder.warn(
                                "malformed_hook_observation",
                                format!(
                                    "durable hook observation at {}:{} was not projected: {error}",
                                    event_ref.chain_root_id, event_ref.chain_seq
                                ),
                            );
                            return Ok(());
                        }
                    };
                self.record_hook_occurrence(
                    &payload.occurrence_thread_id,
                    &payload.hook.occurrence,
                    &event_ref,
                    Some("completed"),
                )?;
                // The daemon is the sole author of these events through one
                // canonical serializer, so structural payload equality is
                // byte equality here.
                match self.observations.get_mut(&payload.observation_id) {
                    Some(existing) if existing.payload == payload => {
                        existing.event_refs.push(event_ref);
                    }
                    Some(_) => bail!(
                        "hook observation `{}` has divergent durable duplicates",
                        payload.observation_id
                    ),
                    None => {
                        self.observations.insert(
                            payload.observation_id.clone(),
                            ObservationFact {
                                payload,
                                event_refs: vec![event_ref],
                            },
                        );
                    }
                }
            }
            ryeos_state::event_types::HOOK_FAILED => {
                let payload: ryeos_runtime::HookFailedPayload =
                    match serde_json::from_value(event.payload.clone()) {
                        Ok(payload) => payload,
                        Err(error) => {
                            self.builder.warn(
                                "malformed_hook_failure",
                                format!(
                                    "durable hook failure at {}:{} was not projected: {error}",
                                    event_ref.chain_root_id, event_ref.chain_seq
                                ),
                            );
                            return Ok(());
                        }
                    };
                self.record_hook_occurrence(
                    &payload.occurrence_thread_id,
                    &payload.hook.occurrence,
                    &event_ref,
                    None,
                )?;
                match self.hook_failures.get_mut(&payload.failure_id) {
                    Some(existing) if existing.payload == payload => {
                        existing.event_refs.push(event_ref);
                    }
                    Some(_) => bail!(
                        "hook failure `{}` has divergent durable duplicates",
                        payload.failure_id
                    ),
                    None => {
                        self.hook_failures.insert(
                            payload.failure_id.clone(),
                            HookFailureFact {
                                payload,
                                event_refs: vec![event_ref],
                            },
                        );
                    }
                }
            }
            ryeos_state::event_types::EDGE_RECORDED
                if event.payload.get("relation").and_then(Value::as_str)
                    == Some("trace_branch") =>
            {
                if let Some(child) = event.payload.get("child_thread_id").and_then(Value::as_str) {
                    let source_id = event
                        .payload
                        .get("parent_event_ref")
                        .and_then(event_id_from_payload)
                        .unwrap_or_else(|| event_id.clone());
                    self.builder.add_relation(FieldFactRelation {
                        id: format!("trace-branch:{event_id}:thread:{child}"),
                        kind: "trace_branch".to_string(),
                        source_id,
                        target_id: format!("thread:{child}"),
                        status: None,
                        directed: true,
                        attributes: json!({
                            "state_anchor_ref": event.payload.get("state_anchor_ref"),
                            "purpose": event.payload.get("purpose"),
                            "restore_contract": event.payload.get("restore_contract"),
                        }),
                        provenance: self
                            .builder
                            .provenance(vec![FieldEvidenceRef::Event { event: event_ref }]),
                    })?;
                }
            }
            ryeos_state::event_types::GRAPH_BRANCH_TAKEN => {
                if let (
                    Some((graph_run_id, definition_ref, effective_definition_digest)),
                    Some(target),
                ) = (
                    graph_identity.as_ref(),
                    event.payload.get("target").and_then(Value::as_str),
                ) && let Some(step) = bounded_u32(&event.payload, "step")
                {
                    let occurrence = OccurrenceKey {
                        thread_id: event.thread_id.clone(),
                        graph_run_id: graph_run_id.clone(),
                        step,
                        attempt: bounded_u32(&event.payload, "attempt").unwrap_or(0),
                        iteration: bounded_u32(&event.payload, "iteration").unwrap_or(0),
                    };
                    let target_id = format!(
                        "graph-node:{definition_ref}@{effective_definition_digest}#{target}"
                    );
                    self.builder.add_relation(FieldFactRelation {
                        id: format!("branch-taken:{}:{target_id}", occurrence.id()),
                        kind: "branch_taken".to_string(),
                        source_id: occurrence.id(),
                        target_id,
                        status: None,
                        directed: true,
                        attributes: json!({}),
                        provenance: self
                            .builder
                            .provenance(vec![FieldEvidenceRef::Event { event: event_ref }]),
                    })?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn anchor_status_cached(
        &mut self,
        event: &PersistedEventRecord,
        cas: Option<&lillux::CasStore>,
    ) -> (
        FieldAnchorConformance,
        FieldManifestVerification,
        Option<String>,
    ) {
        let (conformance, _, _) = anchor_status_with_verifier(event, None);
        if conformance != FieldAnchorConformance::Contract || cas.is_none() {
            return anchor_status_with_verifier(event, None);
        }
        let anchor = ryeos_state::objects::StateAnchorMilestone::from_value(event.payload.clone())
            .expect("conforming state anchor was parsed above");
        let manifest_ref = anchor.payload.manifest_ref;
        let cache_key = format!(
            "{manifest_ref}\0{}\0{}",
            event.chain_root_id, event.thread_id
        );
        if let Some((verification, error)) = self.manifest_verifications.get(&cache_key) {
            return (conformance, *verification, error.clone());
        }
        if self.manifest_verifications.len() >= MAX_MANIFEST_VERIFICATIONS {
            return (
                conformance,
                FieldManifestVerification::NotChecked,
                Some(format!(
                    "document verification limit of {MAX_MANIFEST_VERIFICATIONS} manifests reached"
                )),
            );
        }
        let (_, verification, error) = anchor_status_with_verifier(event, cas);
        self.manifest_verifications
            .insert(cache_key, (verification, error.clone()));
        (conformance, verification, error)
    }

    fn record_graph_event(
        &mut self,
        event: &PersistedEventRecord,
        event_ref: &FieldEventRef,
        graph_run_id: &str,
        definition_ref: &str,
        effective_definition_digest: &str,
    ) -> Result<()> {
        let run_key = (event.thread_id.clone(), graph_run_id.to_string());
        let run = self
            .graph_runs
            .entry(run_key)
            .or_insert_with(|| GraphRunFact {
                thread_id: event.thread_id.clone(),
                graph_run_id: graph_run_id.to_string(),
                definition_ref: definition_ref.to_string(),
                effective_definition_digest: effective_definition_digest.to_string(),
                status: Some("running".to_string()),
                candidate_status: None,
                evidence: Vec::new(),
            });
        if run.definition_ref != definition_ref
            || run.effective_definition_digest != effective_definition_digest
        {
            bail!("graph run `{graph_run_id}` has divergent definition identity");
        }
        if event.event_type == ryeos_state::event_types::GRAPH_COMPLETED {
            run.candidate_status = event
                .payload
                .get("status")
                .and_then(Value::as_str)
                .map(str::to_string);
            run.settle_candidate();
        }
        self.last_graph_run
            .insert(event.thread_id.clone(), graph_run_id.to_string());
        push_evidence(&mut run.evidence, event_ref.clone());

        let Some(step) = bounded_u32(&event.payload, "step") else {
            return Ok(());
        };
        let Some(node) = event.payload.get("node").and_then(Value::as_str) else {
            return Ok(());
        };
        let key = OccurrenceKey {
            thread_id: event.thread_id.clone(),
            graph_run_id: graph_run_id.to_string(),
            step,
            attempt: bounded_u32(&event.payload, "attempt").unwrap_or(0),
            iteration: bounded_u32(&event.payload, "iteration").unwrap_or(0),
        };
        let occurrence = self
            .occurrences
            .entry(key.clone())
            .or_insert_with(|| OccurrenceFact {
                key,
                definition_ref: definition_ref.to_string(),
                effective_definition_digest: effective_definition_digest.to_string(),
                node: node.to_string(),
                status: None,
                evidence: Vec::new(),
            });
        if occurrence.node != node
            || occurrence.definition_ref != definition_ref
            || occurrence.effective_definition_digest != effective_definition_digest
        {
            bail!(
                "graph occurrence `{}` has divergent identity",
                occurrence.key.id()
            );
        }
        occurrence.status = match event.event_type.as_str() {
            ryeos_state::event_types::GRAPH_STEP_STARTED => Some("running".to_string()),
            ryeos_state::event_types::GRAPH_NODE_RETRY => Some("retry".to_string()),
            ryeos_state::event_types::GRAPH_STEP_COMPLETED => event
                .payload
                .get("status")
                .and_then(Value::as_str)
                .map(str::to_string),
            ryeos_state::event_types::GRAPH_FOLLOW_SUSPENDED => Some("suspended".to_string()),
            _ => occurrence.status.clone(),
        };
        push_evidence(&mut occurrence.evidence, event_ref.clone());
        Ok(())
    }

    fn record_hook_occurrence(
        &mut self,
        occurrence_thread_id: &str,
        occurrence: &ryeos_runtime::callback::HookDispatchOccurrence,
        event_ref: &FieldEventRef,
        step_status: Option<&str>,
    ) -> Result<()> {
        if occurrence.owner_kind != "graph" {
            return Ok(());
        }
        let run_ended = match occurrence.event() {
            "graph_started" | "graph_step_completed" => false,
            "graph_completed" => true,
            _ => return Ok(()),
        };
        let Some(graph_run_id) = occurrence.text_coordinate("graph_run_id") else {
            self.builder.warn(
                "malformed_hook_occurrence",
                format!(
                    "graph hook occurrence at {}:{} lacks text `graph_run_id`; run linkage skipped",
                    event_ref.chain_root_id, event_ref.chain_seq
                ),
            );
            return Ok(());
        };
        let definition_ref = &occurrence.definition_ref;
        let effective_definition_digest = &occurrence.effective_definition_digest;
        let run = self
            .graph_runs
            .entry((occurrence_thread_id.to_string(), graph_run_id.to_string()))
            .or_insert_with(|| GraphRunFact {
                thread_id: occurrence_thread_id.to_string(),
                graph_run_id: graph_run_id.to_string(),
                definition_ref: definition_ref.clone(),
                effective_definition_digest: effective_definition_digest.clone(),
                status: Some("running".to_string()),
                candidate_status: None,
                evidence: Vec::new(),
            });
        if run.definition_ref != *definition_ref
            || run.effective_definition_digest != *effective_definition_digest
        {
            bail!("hook graph run `{graph_run_id}` has divergent definition identity");
        }
        // The hook occurrence only says the graph runtime ended its walk. It
        // never settles the run, and it leaves a status the thread terminal
        // event already wrote alone.
        if run_ended {
            run.settle_candidate();
        }
        self.last_graph_run
            .insert(occurrence_thread_id.to_string(), graph_run_id.to_string());
        push_evidence(&mut run.evidence, event_ref.clone());

        if occurrence.event() != "graph_step_completed" {
            return Ok(());
        }
        let (Some(step), Some(node)) = (
            occurrence.counter_coordinate("step"),
            occurrence.text_coordinate("node"),
        ) else {
            self.builder.warn(
                "malformed_hook_occurrence",
                format!(
                    "graph step hook occurrence at {}:{} lacks `step`/`node` coordinates; \
                     occurrence linkage skipped",
                    event_ref.chain_root_id, event_ref.chain_seq
                ),
            );
            return Ok(());
        };
        let key = OccurrenceKey {
            thread_id: occurrence_thread_id.to_string(),
            graph_run_id: graph_run_id.to_string(),
            step,
            attempt: 0,
            iteration: 0,
        };
        let fact = self
            .occurrences
            .entry(key.clone())
            .or_insert_with(|| OccurrenceFact {
                key,
                definition_ref: definition_ref.clone(),
                effective_definition_digest: effective_definition_digest.clone(),
                node: node.to_string(),
                status: step_status.map(str::to_string),
                evidence: Vec::new(),
            });
        if fact.node != node
            || fact.definition_ref != *definition_ref
            || fact.effective_definition_digest != *effective_definition_digest
        {
            bail!("hook occurrence `{}` has divergent identity", fact.key.id());
        }
        if let Some(status) = step_status {
            fact.status = Some(status.to_string());
        }
        push_evidence(&mut fact.evidence, event_ref.clone());
        Ok(())
    }

    fn record_project_observation_occurrence(
        &mut self,
        thread_id: &str,
        observation: &ryeos_state::ProjectObservationRecordedPayload,
        event_ref: &FieldEventRef,
    ) -> Result<()> {
        let occurrence = &observation.occurrence;
        let run = self
            .graph_runs
            .entry((thread_id.to_string(), occurrence.graph_run_id.clone()))
            .or_insert_with(|| GraphRunFact {
                thread_id: thread_id.to_string(),
                graph_run_id: occurrence.graph_run_id.clone(),
                definition_ref: observation.source_definition_ref.clone(),
                effective_definition_digest: observation.source_effective_definition_digest.clone(),
                status: Some("running".to_string()),
                candidate_status: None,
                evidence: Vec::new(),
            });
        if run.definition_ref != observation.source_definition_ref
            || run.effective_definition_digest != observation.source_effective_definition_digest
        {
            bail!(
                "project observation graph run `{}` has divergent definition identity",
                occurrence.graph_run_id
            );
        }
        push_evidence(&mut run.evidence, event_ref.clone());

        let key = OccurrenceKey {
            thread_id: thread_id.to_string(),
            graph_run_id: occurrence.graph_run_id.clone(),
            step: occurrence.step,
            attempt: 0,
            iteration: 0,
        };
        let fact = self
            .occurrences
            .entry(key.clone())
            .or_insert_with(|| OccurrenceFact {
                key,
                definition_ref: observation.source_definition_ref.clone(),
                effective_definition_digest: observation.source_effective_definition_digest.clone(),
                node: occurrence.node.clone(),
                status: Some("completed".to_string()),
                evidence: Vec::new(),
            });
        if fact.node != occurrence.node
            || fact.definition_ref != observation.source_definition_ref
            || fact.effective_definition_digest != observation.source_effective_definition_digest
        {
            bail!(
                "project observation occurrence `{}` has divergent identity",
                fact.key.id()
            );
        }
        if fact.status.is_none() {
            fact.status = Some("completed".to_string());
        }
        push_evidence(&mut fact.evidence, event_ref.clone());
        Ok(())
    }

    fn add_artifact(&mut self, thread_id: &str, artifact: ThreadArtifactRecord) -> Result<()> {
        let id = format!("artifact:{thread_id}:{}", artifact.artifact_id);
        let metadata = artifact.metadata.unwrap_or(Value::Null);
        let is_graph_receipt = artifact.artifact_type == "graph_node_receipt";
        let dispatch = if is_graph_receipt {
            self.validated_receipt_dispatch(
                &id,
                metadata.get("dispatch"),
                "malformed_graph_receipt_dispatch",
            )
        } else {
            None
        };
        let fanout_dispatches = if is_graph_receipt {
            metadata
                .get("fanout")
                .and_then(|fanout| fanout.get("dispatches"))
                .and_then(Value::as_array)
                .map(|dispatches| {
                    dispatches
                        .iter()
                        .filter_map(|value| {
                            self.validated_receipt_dispatch(
                                &id,
                                Some(value),
                                "malformed_graph_receipt_fanout_dispatch",
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let occurrence = metadata
            .get("graph_run_id")
            .and_then(Value::as_str)
            .zip(bounded_u32(&metadata, "step"))
            .map(|(graph_run_id, step)| OccurrenceKey {
                thread_id: thread_id.to_string(),
                graph_run_id: graph_run_id.to_string(),
                step,
                attempt: bounded_u32(&metadata, "attempt").unwrap_or(0),
                iteration: bounded_u32(&metadata, "iteration").unwrap_or(0),
            });
        let evidence = vec![FieldEvidenceRef::Artifact {
            thread_id: thread_id.to_string(),
            artifact_id: artifact.artifact_id,
            content_hash: artifact.content_hash.clone(),
        }];
        self.builder.add_entity(FieldFactEntity {
            id: id.clone(),
            kind: if is_graph_receipt {
                "receipt"
            } else {
                "artifact"
            }
            .to_string(),
            label: artifact.artifact_type.clone(),
            parent_id: Some(format!("thread:{thread_id}")),
            status: None,
            canonical_ref: None,
            source_content_digest: artifact.content_hash.clone(),
            effective_definition_digest: metadata
                .get("effective_definition_digest")
                .and_then(Value::as_str)
                .map(str::to_string),
            admitted_launch_capsule_hash: None,
            event_ref: None,
            artifact_ref: Some(FieldArtifactRef {
                thread_id: thread_id.to_string(),
                artifact_id: artifact.artifact_id,
                content_hash: artifact.content_hash,
            }),
            attributes: json!({
                "thread": self.thread_context(thread_id),
                "artifact_type": artifact.artifact_type,
                "uri": artifact.uri,
                "dispatch": dispatch,
                "fanout_dispatches": fanout_dispatches,
                "metadata": bounded_inline_value(metadata),
            }),
            provenance: self.builder.provenance(evidence.clone()),
        })?;
        self.builder.add_relation(FieldFactRelation {
            id: format!("produced:thread:{thread_id}:{id}"),
            kind: "produced".to_string(),
            source_id: format!("thread:{thread_id}"),
            target_id: id.clone(),
            status: None,
            directed: true,
            attributes: json!({}),
            provenance: self.builder.provenance(evidence.clone()),
        })?;
        if let Some(key) = occurrence {
            self.builder.add_relation(FieldFactRelation {
                id: format!("occurrence-produced:{}:{id}", key.id()),
                kind: "produced".to_string(),
                source_id: key.id(),
                target_id: id,
                status: None,
                directed: true,
                attributes: json!({}),
                provenance: self.builder.provenance(evidence),
            })?;
        }
        Ok(())
    }

    fn validated_receipt_dispatch(
        &mut self,
        receipt_id: &str,
        value: Option<&Value>,
        warning_code: &str,
    ) -> Option<Value> {
        let value = value?;
        let projected = serde_json::from_value::<
            ryeos_runtime::callback_contract::RuntimeDispatchEvidence,
        >(value.clone())
        .map_err(anyhow::Error::from)
        .and_then(|dispatch| {
            dispatch.validate()?;
            serde_json::to_value(dispatch).map_err(anyhow::Error::from)
        });
        match projected {
            Ok(projected) => Some(projected),
            Err(error) => {
                self.builder.warn(
                    warning_code,
                    format!("graph receipt `{receipt_id}` dispatch was not projected: {error}"),
                );
                None
            }
        }
    }

    fn add_result(
        &mut self,
        status: &str,
        thread_id: &str,
        result: ThreadResultRecord,
    ) -> Result<()> {
        let id = format!("result:{thread_id}");
        self.builder.add_entity(FieldFactEntity {
            id: id.clone(),
            kind: "result".to_string(),
            label: result
                .outcome_code
                .clone()
                .unwrap_or_else(|| "result".to_string()),
            parent_id: Some(format!("thread:{thread_id}")),
            status: Some(status.to_string()),
            canonical_ref: None,
            source_content_digest: None,
            effective_definition_digest: None,
            admitted_launch_capsule_hash: None,
            event_ref: None,
            artifact_ref: None,
            attributes: json!({
                "thread": self.thread_context(thread_id),
                "outcome_code": result.outcome_code,
                "result": result.result.map(bounded_inline_value),
                "error": result.error.map(bounded_inline_value),
                "metadata": result.metadata.map(bounded_inline_value),
            }),
            provenance: self.builder.provenance(vec![FieldEvidenceRef::Thread {
                thread_id: thread_id.to_string(),
            }]),
        })?;
        self.builder.add_relation(FieldFactRelation {
            id: format!("has-result:thread:{thread_id}:{id}"),
            kind: "has_result".to_string(),
            source_id: format!("thread:{thread_id}"),
            target_id: id,
            status: Some(status.to_string()),
            directed: true,
            attributes: json!({}),
            provenance: self.builder.provenance(vec![FieldEvidenceRef::Thread {
                thread_id: thread_id.to_string(),
            }]),
        })?;
        Ok(())
    }

    fn finish(mut self) -> Result<super::ui_field::FieldFactsDocument> {
        self.emit_graph_facts()?;
        self.emit_hook_facts()?;
        self.emit_project_observation_facts()?;
        self.emit_provider_call_observation_facts()?;
        self.builder.finish()
    }

    fn emit_graph_facts(&mut self) -> Result<()> {
        for run in self.graph_runs.values() {
            let id = format!("graph-run:{}:{}", run.thread_id, run.graph_run_id);
            let definition_id = format!(
                "definition:{}@{}",
                run.definition_ref, run.effective_definition_digest
            );
            self.builder.add_entity(FieldFactEntity {
                id: id.clone(),
                kind: "graph_run".to_string(),
                label: run.definition_ref.clone(),
                parent_id: Some(format!("thread:{}", run.thread_id)),
                status: run.status.clone(),
                canonical_ref: Some(run.definition_ref.clone()),
                source_content_digest: None,
                effective_definition_digest: Some(run.effective_definition_digest.clone()),
                admitted_launch_capsule_hash: None,
                event_ref: run.evidence.first().cloned(),
                artifact_ref: None,
                attributes: json!({
                    "thread": self.thread_context(&run.thread_id),
                    "graph_run_id": run.graph_run_id,
                    "candidate_status": run.candidate_status,
                }),
                provenance: self.builder.provenance(event_evidence(&run.evidence)),
            })?;
            self.builder.add_relation(FieldFactRelation {
                id: format!("graph-run-definition:{id}:{definition_id}"),
                kind: "executes_definition".to_string(),
                source_id: id,
                target_id: definition_id,
                status: None,
                directed: true,
                attributes: json!({}),
                provenance: self.builder.provenance(event_evidence(&run.evidence)),
            })?;
        }
        for occurrence in self.occurrences.values() {
            let id = occurrence.key.id();
            let run_id = format!(
                "graph-run:{}:{}",
                occurrence.key.thread_id, occurrence.key.graph_run_id
            );
            let node_id = format!(
                "graph-node:{}@{}#{}",
                occurrence.definition_ref, occurrence.effective_definition_digest, occurrence.node
            );
            self.builder.add_entity(FieldFactEntity {
                id: id.clone(),
                kind: "occurrence".to_string(),
                label: occurrence.node.clone(),
                parent_id: Some(run_id.clone()),
                status: occurrence.status.clone(),
                canonical_ref: Some(occurrence.definition_ref.clone()),
                source_content_digest: None,
                effective_definition_digest: Some(occurrence.effective_definition_digest.clone()),
                admitted_launch_capsule_hash: None,
                event_ref: occurrence.evidence.first().cloned(),
                artifact_ref: None,
                attributes: json!({
                    "thread": self.thread_context(&occurrence.key.thread_id),
                    "graph_run_id": occurrence.key.graph_run_id,
                    "node": occurrence.node,
                    "step": occurrence.key.step,
                    "attempt": occurrence.key.attempt,
                    "iteration": occurrence.key.iteration,
                }),
                provenance: self
                    .builder
                    .provenance(event_evidence(&occurrence.evidence)),
            })?;
            self.builder.add_relation(FieldFactRelation {
                id: format!("contains-occurrence:{run_id}:{id}"),
                kind: "contains".to_string(),
                source_id: run_id,
                target_id: id.clone(),
                status: None,
                directed: true,
                attributes: json!({}),
                provenance: self
                    .builder
                    .provenance(event_evidence(&occurrence.evidence)),
            })?;
            self.builder.add_relation(FieldFactRelation {
                id: format!("occurrence-node:{id}:{node_id}"),
                kind: "executes_node".to_string(),
                source_id: id,
                target_id: node_id,
                status: occurrence.status.clone(),
                directed: true,
                attributes: json!({}),
                provenance: self
                    .builder
                    .provenance(event_evidence(&occurrence.evidence)),
            })?;
        }
        Ok(())
    }

    fn emit_hook_facts(&mut self) -> Result<()> {
        for observation in self.observations.values() {
            let payload = &observation.payload;
            let event = observation
                .event_refs
                .first()
                .expect("observation has evidence")
                .clone();
            let mut evidence = vec![FieldEvidenceRef::HookObservation {
                observation_id: payload.observation_id.clone(),
                response_hash: payload.response_hash.clone(),
                occurrence: payload.hook.occurrence.clone(),
                event: event.clone(),
            }];
            evidence.extend(event_evidence(&observation.event_refs));
            self.builder.add_entity(FieldFactEntity {
                id: payload.observation_id.clone(),
                kind: "hook_observation".to_string(),
                label: payload
                    .observation
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("hook observation")
                    .to_string(),
                parent_id: Some(format!("thread:{}", payload.occurrence_thread_id)),
                status: Some("recorded".to_string()),
                canonical_ref: None,
                source_content_digest: None,
                effective_definition_digest: occurrence_effective_definition_digest(
                    &payload.hook.occurrence,
                ),
                admitted_launch_capsule_hash: None,
                event_ref: Some(event.clone()),
                artifact_ref: None,
                attributes: json!({
                    "thread": self.thread_context(&payload.occurrence_thread_id),
                    "hook": payload.hook,
                    "context_hash": payload.context_hash,
                    "response_hash": payload.response_hash,
                    "observation": payload.observation,
                    "duplicate_events": observation.event_refs,
                }),
                provenance: self.builder.provenance(evidence.clone()),
            })?;
            if let (Some(kind), Some(value)) = (
                payload.observation.get("kind").and_then(Value::as_str),
                payload.observation.get("payload"),
            ) {
                add_observation_attachments(
                    &mut self.builder,
                    &payload.observation_id,
                    kind,
                    value,
                )?;
            }
            if let Some(key) =
                occurrence_key_from_hook(&payload.occurrence_thread_id, &payload.hook.occurrence)
            {
                self.builder.add_relation(FieldFactRelation {
                    id: format!("observation-for:{}:{}", payload.observation_id, key.id()),
                    kind: "observes".to_string(),
                    source_id: payload.observation_id.clone(),
                    target_id: key.id(),
                    status: None,
                    directed: true,
                    attributes: json!({}),
                    provenance: self.builder.provenance(evidence),
                })?;
            }
        }
        for failure in self.hook_failures.values() {
            let payload = &failure.payload;
            self.builder.add_entity(FieldFactEntity {
                id: payload.failure_id.clone(),
                kind: "hook_failure".to_string(),
                label: payload.hook.id.clone(),
                parent_id: Some(format!("thread:{}", payload.occurrence_thread_id)),
                status: Some("failed".to_string()),
                canonical_ref: None,
                source_content_digest: None,
                effective_definition_digest: occurrence_effective_definition_digest(
                    &payload.hook.occurrence,
                ),
                admitted_launch_capsule_hash: None,
                event_ref: failure.event_refs.first().cloned(),
                artifact_ref: None,
                attributes: json!({
                    "thread": self.thread_context(&payload.occurrence_thread_id),
                    "hook": payload.hook,
                    "context_hash": payload.context_hash,
                    "response_hash": payload.response_hash,
                    "failure_class": payload.failure_class,
                    "duplicate_events": failure.event_refs,
                }),
                provenance: self.builder.provenance(event_evidence(&failure.event_refs)),
            })?;
        }
        Ok(())
    }

    fn emit_project_observation_facts(&mut self) -> Result<()> {
        for observation in self.project_observations.values() {
            let payload = &observation.payload;
            let event = observation
                .event_refs
                .first()
                .expect("project observation has evidence")
                .clone();
            let evidence = event_evidence(&observation.event_refs);
            self.builder.add_entity(FieldFactEntity {
                id: payload.observation_id.clone(),
                kind: "project_observation".to_string(),
                label: payload.namespace.clone(),
                parent_id: Some(format!("thread:{}", observation.thread_id)),
                status: payload
                    .payload
                    .get("status")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| Some("recorded".to_string())),
                canonical_ref: Some(payload.source_definition_ref.clone()),
                source_content_digest: None,
                effective_definition_digest: Some(
                    payload.source_effective_definition_digest.clone(),
                ),
                admitted_launch_capsule_hash: None,
                event_ref: Some(event.clone()),
                artifact_ref: None,
                attributes: json!({
                    "namespace": payload.namespace,
                    "stable_id": payload.stable_id,
                    "source_definition_ref": payload.source_definition_ref,
                    "source_effective_definition_digest": payload.source_effective_definition_digest,
                    "occurrence": payload.occurrence,
                    "payload_fingerprint": payload.payload_fingerprint,
                    "payload": bounded_inline_value(payload.payload.clone()),
                    "thread": self.thread_context(&observation.thread_id),
                    "duplicate_events": observation.event_refs,
                }),
                provenance: self.builder.provenance(evidence.clone()),
            })?;
            add_observation_attachments(
                &mut self.builder,
                &payload.observation_id,
                &payload.namespace,
                &payload.payload,
            )?;
            let occurrence = OccurrenceKey {
                thread_id: observation.thread_id.clone(),
                graph_run_id: payload.occurrence.graph_run_id.clone(),
                step: payload.occurrence.step,
                attempt: 0,
                iteration: 0,
            };
            self.builder.add_relation(FieldFactRelation {
                id: format!(
                    "project-observation-for:{}:{}",
                    payload.observation_id,
                    occurrence.id()
                ),
                kind: "observes".to_string(),
                source_id: payload.observation_id.clone(),
                target_id: occurrence.id(),
                status: None,
                directed: true,
                attributes: json!({}),
                provenance: self.builder.provenance(evidence.clone()),
            })?;
            self.builder.add_relation(FieldFactRelation {
                id: format!(
                    "records-project-observation:{}:{}",
                    event_entity_id(&event),
                    payload.observation_id
                ),
                kind: "records".to_string(),
                source_id: event_entity_id(&event),
                target_id: payload.observation_id.clone(),
                status: None,
                directed: true,
                attributes: json!({}),
                provenance: self.builder.provenance(evidence),
            })?;
        }
        Ok(())
    }

    fn emit_provider_call_observation_facts(&mut self) -> Result<()> {
        let mut turns = BTreeSet::new();
        let mut records = BTreeMap::<String, (String, String, Vec<FieldEventRef>)>::new();
        for observation in self.provider_call_observations.values() {
            let payload = &observation.payload;
            turns.insert((observation.thread_id.clone(), payload.turn));
            let record = records
                .entry(payload.record_hash.clone())
                .or_insert_with(|| {
                    (
                        payload.answer_digest.clone(),
                        payload.effect_coordinate_digest.clone(),
                        Vec::new(),
                    )
                });
            if record.0 != payload.answer_digest || record.1 != payload.effect_coordinate_digest {
                bail!(
                    "provider record `{}` has divergent projected identity",
                    payload.record_hash
                );
            }
            for event in &observation.event_refs {
                push_evidence(&mut record.2, event.clone());
            }
        }
        for (thread_id, turn) in turns {
            let turn_id = format!("directive-turn:{thread_id}:{turn}");
            self.builder.add_entity(FieldFactEntity {
                id: turn_id,
                kind: "directive_turn".to_string(),
                label: format!("turn {turn}"),
                parent_id: Some(format!("thread:{thread_id}")),
                status: None,
                canonical_ref: None,
                source_content_digest: None,
                effective_definition_digest: None,
                admitted_launch_capsule_hash: None,
                event_ref: None,
                artifact_ref: None,
                attributes: json!({
                    "thread": self.thread_context(&thread_id),
                    "turn": turn,
                }),
                provenance: self
                    .builder
                    .provenance(vec![FieldEvidenceRef::Thread { thread_id }]),
            })?;
        }
        for (record_hash, (answer_digest, effect_coordinate_digest, evidence)) in records {
            self.builder.add_entity(FieldFactEntity {
                id: format!("provider-record:{record_hash}"),
                kind: "provider_record".to_string(),
                label: "provider call record".to_string(),
                parent_id: None,
                status: Some("published".to_string()),
                canonical_ref: None,
                source_content_digest: Some(record_hash.clone()),
                effective_definition_digest: None,
                admitted_launch_capsule_hash: None,
                event_ref: evidence.first().cloned(),
                artifact_ref: None,
                attributes: json!({
                    "record_hash": record_hash,
                    "answer_digest": answer_digest,
                    "effect_coordinate_digest": effect_coordinate_digest,
                }),
                provenance: self.builder.provenance(event_evidence(&evidence)),
            })?;
        }
        for observation in self.provider_call_observations.values() {
            let payload = &observation.payload;
            let event = observation
                .event_refs
                .first()
                .expect("provider-call observation has evidence")
                .clone();
            let evidence = event_evidence(&observation.event_refs);
            let turn_id = format!("directive-turn:{}:{}", observation.thread_id, payload.turn);
            let record_id = format!("provider-record:{}", payload.record_hash);
            let source = serde_json::to_value(payload.source)?;
            let publication = serde_json::to_value(payload.publication)?;
            self.builder.add_entity(FieldFactEntity {
                id: payload.observation_id.clone(),
                kind: "provider_call_observation".to_string(),
                label: source.as_str().unwrap_or("provider call").to_string(),
                parent_id: Some(turn_id.clone()),
                status: source.as_str().map(str::to_string),
                canonical_ref: None,
                source_content_digest: Some(payload.record_hash.clone()),
                effective_definition_digest: None,
                admitted_launch_capsule_hash: None,
                event_ref: Some(event.clone()),
                artifact_ref: None,
                attributes: json!({
                    "thread": self.thread_context(&observation.thread_id),
                    "turn": payload.turn,
                    "attempt_number": payload.attempt_number,
                    "effect_coordinate_digest": payload.effect_coordinate_digest,
                    "source": source,
                    "answer_digest": payload.answer_digest,
                    "record_hash": payload.record_hash,
                    "publication": publication,
                    "replayed_from": payload.replayed_from,
                    "duplicate_events": observation.event_refs,
                }),
                provenance: self.builder.provenance(evidence.clone()),
            })?;
            for (kind, source_id, target_id) in [
                ("observes", payload.observation_id.clone(), turn_id),
                ("evidences", payload.observation_id.clone(), record_id),
                (
                    "records",
                    event_entity_id(&event),
                    payload.observation_id.clone(),
                ),
            ] {
                self.builder.add_relation(FieldFactRelation {
                    id: format!("provider-call-{kind}:{source_id}:{target_id}"),
                    kind: kind.to_string(),
                    source_id,
                    target_id,
                    status: None,
                    directed: true,
                    attributes: json!({}),
                    provenance: self.builder.provenance(evidence.clone()),
                })?;
            }
        }
        Ok(())
    }

    fn thread_context(&self, thread_id: &str) -> Value {
        json!({
            "id": thread_id,
            "facets": self.thread_facets.get(thread_id).cloned().unwrap_or_default(),
        })
    }
}

/// Lift the renderer-neutral attachments carried by a normalized milestone or
/// hook observation into the generic field document. The evidence kind and
/// payload remain opaque: this recognizes only the shared preview location and
/// scalar metric shape, never a project namespace or domain field.
fn add_observation_attachments(
    builder: &mut FieldFactsBuilder,
    entity_id: &str,
    kind: &str,
    payload: &Value,
) -> Result<()> {
    if let Some(preview) = payload.pointer("/metadata/preview") {
        match normalize_indexed_grid_preview(entity_id, kind, payload, preview) {
            Ok(preview) => builder.add_preview(preview)?,
            Err(message) => builder.warn("invalid_observation_preview", message),
        }
    }

    if let Some(metrics) = payload.get("metrics").and_then(Value::as_object) {
        for (index, (label, value)) in metrics.iter().take(64).enumerate() {
            if !matches!(
                value,
                Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Null
            ) {
                builder.warn(
                    "invalid_observation_metric",
                    format!("observation metric `{label}` is not scalar"),
                );
                continue;
            }
            let key_hash = lillux::sha256_hex(label.as_bytes());
            builder.add_metric(json!({
                "id": format!("metric:{entity_id}:{index}:{}", &key_hash[..16]),
                "label": label,
                "value": value,
            }));
        }
        if metrics.len() > 64 {
            builder.warn(
                "observation_metric_limit",
                "observation exposes more than 64 scalar metrics",
            );
        }
    }
    Ok(())
}

fn normalize_indexed_grid_preview(
    entity_id: &str,
    kind: &str,
    payload: &Value,
    preview: &Value,
) -> std::result::Result<Value, String> {
    let preview = preview
        .as_object()
        .ok_or_else(|| "observation metadata.preview must be an object".to_string())?;
    if preview.get("schema_version").and_then(Value::as_str) != Some("ryeos.ui.indexed_grid.v1")
        || preview.get("kind").and_then(Value::as_str) != Some("indexed_grid")
    {
        return Err("observation preview is not ryeos.ui.indexed_grid.v1".to_string());
    }
    let width = preview
        .get("width")
        .and_then(Value::as_u64)
        .filter(|value| (1..=512).contains(value))
        .ok_or_else(|| "observation preview width is outside 1..=512".to_string())?;
    let height = preview
        .get("height")
        .and_then(Value::as_u64)
        .filter(|value| (1..=512).contains(value))
        .ok_or_else(|| "observation preview height is outside 1..=512".to_string())?;
    if width.saturating_mul(height) > 262_144 {
        return Err("observation preview exceeds 262144 decoded cells".to_string());
    }
    let palette = preview
        .get("palette")
        .and_then(Value::as_array)
        .filter(|palette| palette.len() <= 256)
        .ok_or_else(|| "observation preview palette is missing or oversized".to_string())?;
    let mut grid = json!({
        "width": width,
        "height": height,
        "palette": palette,
    });
    if preview.get("encoding").and_then(Value::as_str) == Some("rle-v1") {
        let runs = preview
            .get("runs")
            .and_then(Value::as_array)
            .ok_or_else(|| "rle-v1 observation preview requires runs".to_string())?;
        grid["rle"] = json!(runs);
    } else if let Some(cells) = preview.get("cells").and_then(Value::as_array) {
        grid["cells"] = json!(cells);
    } else {
        return Err("observation preview requires rle-v1 runs or cells".to_string());
    }
    if let Some(labels) = preview.get("labels").and_then(Value::as_array) {
        grid["labels"] = json!(labels);
    }
    let preview_hash = lillux::sha256_hex(entity_id.as_bytes());
    let mut normalized = json!({
        "id": format!("preview:{}", &preview_hash[..32]),
        "entity_id": entity_id,
        "kind": "indexed_grid",
        "label": payload
            .get("state_id")
            .and_then(Value::as_str)
            .unwrap_or(kind),
        "grid": grid,
    });
    if let Some(comparison_key) = payload
        .get("comparison_key")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 1024)
    {
        normalized["comparison_key"] = json!(comparison_key);
    }
    Ok(normalized)
}

fn field_event_ref(event: &PersistedEventRecord) -> Result<FieldEventRef> {
    let chain_seq = u64::try_from(event.chain_seq).context("event chain sequence is negative")?;
    let event_hash = event
        .event_hash
        .clone()
        .ok_or_else(|| anyhow::anyhow!("indexed event has no durable event hash"))?;
    Ok(FieldEventRef {
        chain_root_id: event.chain_root_id.clone(),
        chain_seq,
        event_hash,
    })
}

fn event_entity_id(event: &FieldEventRef) -> String {
    format!(
        "event:{}:{}:{}",
        event.chain_root_id, event.chain_seq, event.event_hash
    )
}

fn event_id_from_payload(value: &Value) -> Option<String> {
    let chain_root_id = value.get("chain_root_id")?.as_str()?;
    let chain_seq = value.get("chain_seq")?.as_u64()?;
    let event_hash = value.get("event_hash")?.as_str()?;
    Some(format!("event:{chain_root_id}:{chain_seq}:{event_hash}"))
}

fn event_graph_identity(
    event: &PersistedEventRecord,
    current: Option<&(String, String, String)>,
) -> Result<Option<(String, String, String)>> {
    let may_inherit_context = matches!(
        event.event_type.as_str(),
        ryeos_state::event_types::MILESTONE | ryeos_state::event_types::CHILD_THREAD_SPAWNED
    );
    let authored = [
        "graph_run_id",
        "definition_ref",
        "effective_definition_digest",
    ]
    .map(|field| {
        event
            .payload
            .get(field)
            .map(|value| {
                value.as_str().map(str::to_string).ok_or_else(|| {
                    anyhow::anyhow!(
                        "graph event `{}` field `{field}` must be a string",
                        event.event_type
                    )
                })
            })
            .transpose()
    });
    let [graph_run_id, definition_ref, effective_definition_digest] = authored;
    let graph_run_id = graph_run_id?;
    let definition_ref = definition_ref?;
    let effective_definition_digest = effective_definition_digest?;
    if graph_run_id.is_none() && definition_ref.is_none() && effective_definition_digest.is_none() {
        return Ok(may_inherit_context.then(|| current.cloned()).flatten());
    }
    let inherited = may_inherit_context.then_some(current).flatten();
    let graph_run_id = graph_run_id
        .or_else(|| inherited.map(|identity| identity.0.clone()))
        .ok_or_else(|| anyhow::anyhow!("graph event has partial identity: missing graph_run_id"))?;
    let definition_ref = definition_ref
        .or_else(|| inherited.map(|identity| identity.1.clone()))
        .ok_or_else(|| {
            anyhow::anyhow!("graph event has partial identity: missing definition_ref")
        })?;
    let effective_definition_digest = effective_definition_digest
        .or_else(|| inherited.map(|identity| identity.2.clone()))
        .ok_or_else(|| {
            anyhow::anyhow!("graph event has partial identity: missing effective_definition_digest")
        })?;
    if graph_run_id.is_empty() || graph_run_id.trim() != graph_run_id || graph_run_id.len() > 256 {
        bail!("graph event graph_run_id must be non-empty, trimmed, and bounded");
    }
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(&definition_ref)
        .map_err(|error| anyhow::anyhow!("graph event definition_ref is invalid: {error}"))?;
    if canonical.kind != "graph" {
        bail!("graph event definition_ref must identify a graph");
    }
    ryeos_engine::resolution::EffectiveDefinitionDigest::parse(effective_definition_digest.clone())
        .map_err(|error| anyhow::anyhow!("graph event effective digest is invalid: {error}"))?;
    Ok(Some((
        graph_run_id,
        definition_ref,
        effective_definition_digest,
    )))
}

fn occurrence_key_from_hook(
    thread_id: &str,
    occurrence: &ryeos_runtime::callback::HookDispatchOccurrence,
) -> Option<OccurrenceKey> {
    if occurrence.owner_kind == "graph" && occurrence.event() == "graph_step_completed" {
        Some(OccurrenceKey {
            thread_id: thread_id.to_string(),
            graph_run_id: occurrence.text_coordinate("graph_run_id")?.to_string(),
            step: occurrence.counter_coordinate("step")?,
            attempt: 0,
            iteration: 0,
        })
    } else {
        None
    }
}

fn occurrence_effective_definition_digest(
    occurrence: &ryeos_runtime::callback::HookDispatchOccurrence,
) -> Option<String> {
    (occurrence.owner_kind == "graph").then(|| occurrence.effective_definition_digest.clone())
}

fn bounded_u32(value: &Value, key: &str) -> Option<u32> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
}

fn push_evidence(evidence: &mut Vec<FieldEventRef>, event: FieldEventRef) {
    if evidence.len() < 32 && !evidence.contains(&event) {
        evidence.push(event);
    }
}

fn event_evidence(events: &[FieldEventRef]) -> Vec<FieldEvidenceRef> {
    events
        .iter()
        .take(32)
        .cloned()
        .map(|event| FieldEvidenceRef::Event { event })
        .collect()
}

fn bounded_inline_value(value: Value) -> Value {
    let canonical = lillux::canonical_json(&value).unwrap_or_default();
    if canonical.len() <= MAX_INLINE_RESULT_BYTES {
        value
    } else {
        json!({
            "omitted": true,
            "reason": "inline_value_limit",
            "content_hash": lillux::sha256_hex(canonical.as_bytes()),
            "bytes": canonical.len(),
        })
    }
}

/// Chain replay is not scoped to the selected thread. Refuse an event owned
/// outside the signed-authorized structural closure, including cross-thread
/// references that its projected payload could otherwise disclose. This is
/// deliberately a refusal, never silent event filtering or a partial braid.
fn require_execution_event_scope(
    event: &PersistedEventRecord,
    authorized_threads: &BTreeSet<String>,
) -> std::result::Result<(), HandlerError> {
    if !authorized_threads.contains(&event.thread_id)
        || !authorized_threads.contains(&event.chain_root_id)
    {
        return Err(HandlerError::NotFound);
    }
    let mut pending = vec![&event.payload];
    let mut inspected = 0usize;
    while let Some(value) = pending.pop() {
        inspected += 1;
        if inspected > 65_536 {
            return Err(HandlerError::NotFound);
        }
        match value {
            Value::Object(fields) => {
                for (key, child) in fields {
                    if key == "thread_id" || key.ends_with("_thread_id") {
                        if !child.is_null()
                            && !child
                                .as_str()
                                .is_some_and(|id| authorized_threads.contains(id))
                        {
                            return Err(HandlerError::NotFound);
                        }
                    } else if key == "thread_ids" || key.ends_with("_thread_ids") {
                        let Some(ids) = child.as_array() else {
                            return Err(HandlerError::NotFound);
                        };
                        if ids.iter().any(|value| {
                            !value
                                .as_str()
                                .is_some_and(|id| authorized_threads.contains(id))
                        }) {
                            return Err(HandlerError::NotFound);
                        }
                    } else {
                        pending.push(child);
                    }
                }
            }
            Value::Array(values) => pending.extend(values),
            _ => {}
        }
    }
    Ok(())
}

fn bounded_event_attributes(
    event: &PersistedEventRecord,
    policy: &EventAttributePolicy,
) -> Result<Value> {
    let mut attributes = Map::new();
    attributes.insert("event_type".to_string(), json!(event.event_type));
    attributes.insert("timestamp".to_string(), json!(event.ts));
    for key in &policy.attributes {
        if let Some(value) = event.payload.get(key.as_str()) {
            attributes.insert(key.clone(), value.clone());
        }
    }
    if policy.inline_payload_events.contains(&event.event_type)
        && let Some(payload) = event.payload.get("payload")
    {
        attributes.insert("payload".to_string(), bounded_inline_value(payload.clone()));
    }
    let value = Value::Object(attributes);
    let bytes = lillux::canonical_json(&value)?.len();
    if bytes > MAX_FIELD_FACT_ATTRIBUTE_BYTES {
        return Ok(json!({
            "event_type": event.event_type,
            "timestamp": event.ts,
            "payload_omitted": true,
            "payload_omitted_reason": "field_attribute_limit",
        }));
    }
    Ok(value)
}

#[cfg(test)]
fn anchor_status(payload: Value) -> (FieldAnchorConformance, FieldManifestVerification) {
    let event = PersistedEventRecord {
        event_id: 0,
        event_hash: None,
        chain_root_id: String::new(),
        chain_seq: 0,
        thread_id: String::new(),
        thread_seq: 0,
        event_type: ryeos_state::event_types::MILESTONE.to_string(),
        storage_class: "indexed".to_string(),
        ts: String::new(),
        prev_chain_event_hash: None,
        prev_thread_event_hash: None,
        payload,
    };
    let (conformance, verification, _) = anchor_status_with_verifier(&event, None);
    (conformance, verification)
}

fn anchor_status_with_verifier(
    event: &PersistedEventRecord,
    cas: Option<&lillux::CasStore>,
) -> (
    FieldAnchorConformance,
    FieldManifestVerification,
    Option<String>,
) {
    let nested_manifest = event
        .payload
        .get("payload")
        .and_then(|payload| payload.get("manifest_ref"));
    let mut verification = match nested_manifest {
        None | Some(Value::Null) => FieldManifestVerification::NotProvided,
        Some(_) => FieldManifestVerification::NotChecked,
    };
    let anchor = match ryeos_state::objects::StateAnchorMilestone::from_value(event.payload.clone())
    {
        Ok(anchor) => anchor,
        Err(_) => {
            return (FieldAnchorConformance::Malformed, verification, None);
        }
    };
    let conformance = FieldAnchorConformance::Contract;
    let payload = serde_json::to_value(&anchor.payload)
        .expect("validated state-anchor payload must serialize");
    let mut verification_error = None;
    if let Some(cas) = cas {
        match verify_state_manifest(&payload, event, cas) {
            Ok(()) => verification = FieldManifestVerification::Verified,
            Err(error) => {
                verification = FieldManifestVerification::Failed;
                let message = format!("{error:#}");
                verification_error = Some(message.chars().take(512).collect());
            }
        }
    }
    (conformance, verification, verification_error)
}

fn verify_state_manifest(
    payload: &Value,
    event: &PersistedEventRecord,
    cas: &lillux::CasStore,
) -> Result<()> {
    let manifest_ref = payload
        .get("manifest_ref")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("state anchor has no manifest_ref"))?;
    let manifest_hash = manifest_ref
        .strip_prefix("cas:")
        .ok_or_else(|| anyhow::anyhow!("manifest_ref must use cas:<hash>"))?;
    if !lillux::valid_hash(manifest_hash)
        || manifest_hash.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        bail!("manifest_ref does not contain a canonical SHA-256 hash");
    }
    let expected_state_digest = format!("sha256:{manifest_hash}");
    if payload.get("state_digest").and_then(Value::as_str) != Some(expected_state_digest.as_str()) {
        bail!("state_digest does not commit to the referenced manifest");
    }
    let manifest_value = cas
        .get_object(manifest_hash)?
        .ok_or_else(|| anyhow::anyhow!("referenced state manifest is missing"))?;
    let manifest = ryeos_state::objects::StateManifest::from_current_value(manifest_value)?;
    if manifest.publisher_chain_root_id != event.chain_root_id
        || manifest.publisher_thread_id != event.thread_id
    {
        bail!("state manifest publisher does not match the anchor event");
    }
    let restore_bytes = cas
        .get_blob(&manifest.restore.blob_hash)?
        .ok_or_else(|| anyhow::anyhow!("state manifest restore blob is missing"))?;
    if u64::try_from(restore_bytes.len()).ok() != Some(manifest.restore.size_bytes) {
        bail!("state manifest restore blob size does not match the manifest");
    }
    let restore: Value =
        serde_json::from_slice(&restore_bytes).context("decode state manifest restore contract")?;
    if !restore.is_object() {
        bail!("state manifest restore contract must decode to an object");
    }
    let canonical_restore =
        lillux::canonical_json(&restore).context("canonicalize state manifest restore contract")?;
    if canonical_restore.as_bytes() != restore_bytes.as_slice() {
        bail!("state manifest restore bytes are not canonical JSON");
    }
    for object in &manifest.objects {
        let bytes = cas
            .get_blob(&object.blob_hash)?
            .ok_or_else(|| anyhow::anyhow!("state manifest input {:?} is missing", object.name))?;
        if u64::try_from(bytes.len()).ok() != Some(object.size_bytes) {
            bail!(
                "state manifest input {:?} size does not match the manifest",
                object.name
            );
        }
    }
    Ok(())
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: SERVICE_REF,
    endpoint: ENDPOINT,
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &[],
    handler: |params, ctx, state| Box::pin(async move { handle(params, ctx, state).await }),
};

pub const OCCURRENCE_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: OCCURRENCE_SERVICE_REF,
    endpoint: OCCURRENCE_ENDPOINT,
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &[],
    handler: |params, ctx, state| {
        Box::pin(async move { handle_occurrence(params, ctx, state).await })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_artifact_budget_accepts_exact_boundary_and_refuses_overflow() {
        let mut budget = DetailBudget::default();
        assert!(budget.admit_artifact(MAX_DETAIL_BYTES));
        assert!(!budget.admit_bytes(1));
        assert_eq!(budget.artifact_items, 1);
        assert_eq!(budget.bytes, MAX_DETAIL_BYTES);

        let mut budget = DetailBudget::default();
        for _ in 0..MAX_DETAIL_ARTIFACT_ITEMS {
            assert!(budget.admit_artifact(1));
        }
        assert!(!budget.admit_artifact(1));
        assert_eq!(budget.artifact_items, MAX_DETAIL_ARTIFACT_ITEMS);

        let mut budget = DetailBudget::default();
        assert!(budget.admit_bytes(MAX_DETAIL_BYTES - 1));
        assert!(budget.admit_artifact(1));
        assert!(!budget.admit_bytes(1));
        assert_eq!(budget.bytes, MAX_DETAIL_BYTES);
    }

    #[test]
    fn execution_detail_limit_retains_earlier_facts_and_withholds_later_details() {
        let mut assembler = ExecutionAssembler::new(
            FieldFactSubject {
                kind: "thread".to_string(),
                id: "T-root".to_string(),
                definition_ref: None,
                effective_definition_digest: None,
            },
            EventAttributePolicy::shipped(),
        );
        let artifact = |artifact_id| ThreadArtifactRecord {
            artifact_id,
            artifact_type: "test_artifact".to_string(),
            uri: format!("cas://artifact/{artifact_id}"),
            content_hash: None,
            metadata: None,
        };
        let mut budget = DetailBudget::default();
        assert!(
            assembler
                .add_bounded_artifact(&mut budget, "T-root", artifact(1))
                .unwrap()
        );

        // Model prior admitted details consuming the remaining byte allowance.
        // The handler stops its detail walk at this first refusal.
        let remaining = MAX_DETAIL_BYTES - budget.bytes;
        assert!(budget.admit_bytes(remaining));
        assert!(
            !assembler
                .add_bounded_artifact(&mut budget, "T-root", artifact(2))
                .unwrap()
        );
        assembler.mark_detail_limited();
        let document = assembler.finish().unwrap();
        assert!(document.truncated);
        assert!(
            document
                .warnings
                .iter()
                .any(|warning| warning["code"] == "execution_detail_limit")
        );
        assert!(
            document
                .entities
                .iter()
                .any(|entity| entity.id == "artifact:T-root:1")
        );
        assert!(
            !document
                .entities
                .iter()
                .any(|entity| entity.id == "artifact:T-root:2")
        );
        assert!(
            !document
                .entities
                .iter()
                .any(|entity| entity.id == "result:T-root")
        );
    }

    #[test]
    fn execution_result_overflow_retains_prior_thread_detail_and_marks_truncation() {
        let mut assembler = ExecutionAssembler::new(
            FieldFactSubject {
                kind: "thread".to_string(),
                id: "T-root".to_string(),
                definition_ref: None,
                effective_definition_digest: None,
            },
            EventAttributePolicy::shipped(),
        );
        let mut budget = DetailBudget::default();
        assert!(
            assembler
                .add_bounded_artifact(
                    &mut budget,
                    "T-earlier",
                    ThreadArtifactRecord {
                        artifact_id: 1,
                        artifact_type: "test_artifact".to_string(),
                        uri: "cas://artifact/1".to_string(),
                        content_hash: None,
                        metadata: None,
                    },
                )
                .unwrap()
        );
        let remaining = MAX_DETAIL_BYTES - budget.bytes;
        assert!(budget.admit_bytes(remaining));
        assert!(
            !assembler
                .add_bounded_result(
                    &mut budget,
                    "completed",
                    "T-later",
                    ThreadResultRecord {
                        outcome_code: Some("later".to_string()),
                        result: None,
                        error: None,
                        metadata: None,
                    },
                )
                .unwrap()
        );
        assembler.mark_detail_limited();
        let document = assembler.finish().unwrap();
        assert!(document.truncated);
        assert!(
            document
                .warnings
                .iter()
                .any(|warning| warning["code"] == "execution_detail_limit")
        );
        assert!(
            document
                .entities
                .iter()
                .any(|entity| entity.id == "artifact:T-earlier:1")
        );
        assert!(
            !document
                .entities
                .iter()
                .any(|entity| entity.id == "result:T-later")
        );
    }

    #[test]
    fn execution_event_scope_refuses_foreign_owner_and_nested_thread_references() {
        let allowed = BTreeSet::from(["T-root".to_string(), "T-child".to_string()]);
        let valid = event(
            1,
            "graph_step_completed",
            json!({"child_thread_id":"T-child","payload":{"occurrence_thread_id":"T-root"}}),
        );
        assert!(require_execution_event_scope(&valid, &allowed).is_ok());

        let mut foreign_owner = valid.clone();
        foreign_owner.thread_id = "T-foreign".to_string();
        assert!(require_execution_event_scope(&foreign_owner, &allowed).is_err());
        let mut foreign_child = valid.clone();
        foreign_child.payload["child_thread_id"] = json!("T-foreign");
        assert!(require_execution_event_scope(&foreign_child, &allowed).is_err());
        let mut foreign_nested = valid;
        foreign_nested.payload["payload"]["occurrence_thread_id"] = json!("T-foreign");
        assert!(require_execution_event_scope(&foreign_nested, &allowed).is_err());
    }

    #[test]
    fn bounded_tree_does_not_publish_unverified_child_existence() {
        let mut tree = ryeos_app::thread_lifecycle::ExecutionTreeResult {
            root_thread_id: Some("T-root".to_string()),
            threads: vec![tree_view("T-root", None, "root", 0, true)],
            truncated: true,
        };
        ryeos_app::thread_tree_read::mask_unverified_tree_edges(&mut tree, 1, 1);
        assert!(tree.truncated);
        assert!(!tree.threads[0].tree.has_children);

        tree.threads
            .push(tree_view("T-child", Some("T-root"), "spawned", 1, true));
        ryeos_app::thread_tree_read::mask_unverified_tree_edges(&mut tree, 1, 8);
        assert!(tree.truncated); // depth boundary, not a claim of unseen children
        assert!(tree.threads[0].tree.has_children); // visible authorized edge
        assert!(!tree.threads[1].tree.has_children); // hidden edge is not disclosed
    }

    #[test]
    fn event_derived_facet_projection_is_not_snapshot_facet_authority() {
        let mut row = tree_view("T-root", None, "root", 0, false);
        row.thread
            .facets
            .insert("game".to_string(), "projected".to_string());
        let mut tree = ryeos_app::thread_lifecycle::ExecutionTreeResult {
            root_thread_id: Some("T-root".to_string()),
            threads: vec![row],
            truncated: false,
        };
        ryeos_app::thread_tree_read::mask_unverified_tree_facets(&mut tree);
        assert!(tree.threads[0].thread.facets.is_empty());
    }

    #[test]
    fn signed_facet_fold_keeps_newest_value_and_rejects_malformed_history() {
        let mut facets = BTreeMap::new();
        fold_signed_facet(&mut facets, &json!({"key": "game", "value": "new"})).unwrap();
        fold_signed_facet(&mut facets, &json!({"key": "game", "value": "old"})).unwrap();
        fold_signed_facet(&mut facets, &json!({"key": "fleet", "value": "run-1"})).unwrap();
        assert_eq!(facets.get("game").map(String::as_str), Some("new"));
        assert_eq!(facets.get("fleet").map(String::as_str), Some("run-1"));
        fold_signed_facet(&mut facets, &json!({"key": "  ", "value": "x"})).unwrap();
        assert_eq!(facets.get("  ").map(String::as_str), Some("x"));
        assert!(fold_signed_facet(&mut facets, &json!({"key": "", "value": "x"})).is_err());
        assert!(fold_signed_facet(&mut facets, &json!({"key": "game", "value": 4})).is_err());
    }

    fn tree_view(
        thread_id: &str,
        parent_thread_id: Option<&str>,
        relation: &str,
        depth: usize,
        has_children: bool,
    ) -> ryeos_app::thread_lifecycle::ExecutionTreeView {
        ryeos_app::thread_lifecycle::ExecutionTreeView {
            thread: ryeos_app::thread_lifecycle::ThreadListView {
                item: ryeos_app::state_store::ThreadListItem {
                    thread_id: thread_id.to_string(),
                    chain_root_id: "T-root".to_string(),
                    kind: "graph".to_string(),
                    status: "running".to_string(),
                    item_ref: "graph:test/fan-in".to_string(),
                    launch_mode: "detached".to_string(),
                    current_site_id: "site:test".to_string(),
                    origin_site_id: "site:test".to_string(),
                    upstream_thread_id: None,
                    successor_thread_id: None,
                    requested_by: None,
                    project_root: None,
                    project_authority: None,
                    lifecycle_authority: None,
                    admitted_launch_capsule_hash: None,
                    created_at: "2026-08-05T00:00:00Z".to_string(),
                    updated_at: "2026-08-05T00:00:01Z".to_string(),
                },
                execution: ryeos_app::thread_lifecycle::ExecutionFacts {
                    supports_continuation: true,
                    supports_operator_followup: false,
                },
                follow: None,
                project: None,
                pending: 0,
                facets: BTreeMap::new(),
                title: None,
                current_node: None,
                error: None,
            },
            tree: ryeos_app::thread_lifecycle::ExecutionTreePosition {
                parent_thread_id: parent_thread_id.map(str::to_string),
                relation: relation.to_string(),
                depth,
                has_children,
            },
        }
    }

    fn event(chain_seq: i64, event_type: &str, payload: Value) -> PersistedEventRecord {
        PersistedEventRecord {
            event_id: chain_seq,
            event_hash: Some(format!("{:064x}", chain_seq)),
            chain_root_id: "T-root".to_string(),
            chain_seq,
            thread_id: "T-root".to_string(),
            thread_seq: chain_seq,
            event_type: event_type.to_string(),
            storage_class: "indexed".to_string(),
            ts: format!("2026-08-04T00:00:{chain_seq:02}Z"),
            prev_chain_event_hash: None,
            prev_thread_event_hash: None,
            payload,
        }
    }

    fn graph_event(seq: i64, event_type: &str, status: Option<&str>) -> PersistedEventRecord {
        let mut payload = json!({
            "graph_run_id": "G-1",
            "definition_ref": "graph:test/build",
            "effective_definition_digest": "d".repeat(64),
        });
        if let Some(status) = status {
            payload["status"] = json!(status);
        }
        event(seq, event_type, payload)
    }

    fn run_status(facts: &super::super::ui_field::FieldFactsDocument) -> Option<String> {
        facts
            .entities
            .iter()
            .find(|entity| entity.kind == "graph_run")
            .expect("graph run entity")
            .status
            .clone()
    }

    fn graph_completed_hook() -> ryeos_runtime::callback::HookDispatchOccurrence {
        ryeos_runtime::callback::HookDispatchOccurrence::new(
            "graph",
            "graph_completed",
            "graph:test/build",
            "r".repeat(64),
            "d".repeat(64),
        )
        .with_text_coordinate("graph_run_id", "G-1")
    }

    #[test]
    fn graph_completed_is_a_candidate_never_a_terminal_run_status() {
        let mut assembler = assembler();
        assembler
            .add_event(graph_event(1, "graph_started", None))
            .unwrap();
        assembler
            .add_event(graph_event(2, "graph_completed", Some("error")))
            .unwrap();
        let facts = assembler.finish().unwrap();
        assert_eq!(run_status(&facts).as_deref(), Some("settling"));
        let run = facts
            .entities
            .iter()
            .find(|entity| entity.kind == "graph_run")
            .unwrap();
        assert_eq!(run.attributes["candidate_status"], "error");

        let mut assembler = self::assembler();
        assembler
            .add_event(graph_event(1, "graph_completed", Some("ok")))
            .unwrap();
        let facts = assembler.finish().unwrap();
        assert_eq!(run_status(&facts).as_deref(), Some("settling"));
    }

    #[test]
    fn running_graph_run_stays_running_without_a_thread_terminal() {
        let mut assembler = assembler();
        assembler
            .add_event(graph_event(1, "graph_started", None))
            .unwrap();
        let facts = assembler.finish().unwrap();
        assert_eq!(run_status(&facts).as_deref(), Some("running"));
    }

    #[test]
    fn graph_run_is_terminal_only_after_the_thread_terminal_event() {
        for (thread_event, expected) in [
            (ryeos_state::event_types::THREAD_COMPLETED, "completed"),
            (ryeos_state::event_types::THREAD_FAILED, "failed"),
            (ryeos_state::event_types::THREAD_CANCELLED, "cancelled"),
            (ryeos_state::event_types::THREAD_KILLED, "killed"),
            (ryeos_state::event_types::THREAD_TIMED_OUT, "timed_out"),
            (ryeos_state::event_types::THREAD_CONTINUED, "continued"),
        ] {
            let mut assembler = assembler();
            assembler
                .add_event(graph_event(1, "graph_completed", Some("ok")))
                .unwrap();
            assembler
                .add_event(event(2, thread_event, json!({})))
                .unwrap();
            let facts = assembler.finish().unwrap();
            assert_eq!(run_status(&facts).as_deref(), Some(expected));
        }
    }

    #[test]
    fn failed_finalization_after_graph_completed_ok_ends_failed() {
        let mut assembler = assembler();
        assembler
            .add_event(graph_event(1, "graph_completed", Some("ok")))
            .unwrap();
        assembler
            .add_event(event(
                2,
                ryeos_state::event_types::THREAD_FAILED,
                json!({"error": "accounting integrity"}),
            ))
            .unwrap();
        let facts = assembler.finish().unwrap();
        assert_eq!(run_status(&facts).as_deref(), Some("failed"));
        let run = facts
            .entities
            .iter()
            .find(|entity| entity.kind == "graph_run")
            .unwrap();
        assert_eq!(run.attributes["candidate_status"], "ok");
    }

    #[test]
    fn graph_completed_hook_after_event_does_not_overwrite_status() {
        let mut assembler = assembler();
        assembler
            .add_event(graph_event(1, "graph_completed", Some("error")))
            .unwrap();
        let event_ref = field_event_ref(&event(9, "hook_observation_recorded", json!({}))).unwrap();
        assembler
            .record_hook_occurrence("T-root", &graph_completed_hook(), &event_ref, None)
            .unwrap();
        let facts = assembler.finish().unwrap();
        assert_eq!(run_status(&facts).as_deref(), Some("settling"));

        // The hook arriving after the thread terminal leaves the terminal
        // status alone.
        let mut assembler = self::assembler();
        assembler
            .add_event(graph_event(1, "graph_completed", Some("ok")))
            .unwrap();
        assembler
            .add_event(event(2, ryeos_state::event_types::THREAD_FAILED, json!({})))
            .unwrap();
        assembler
            .record_hook_occurrence("T-root", &graph_completed_hook(), &event_ref, None)
            .unwrap();
        let facts = assembler.finish().unwrap();
        assert_eq!(run_status(&facts).as_deref(), Some("failed"));
    }

    #[test]
    fn cut_anchor_must_survive_bounded_selected_thread_projection() {
        let authorized = ["T-root".to_string()].into_iter().collect();
        let safe = event(1, "thread_started", json!({}));
        let anchor = event(
            2,
            "child_thread_spawned",
            json!({"child_thread_id": "T-outside"}),
        );
        assert!(require_execution_event_scope(&anchor, &authorized).is_err());
        let safe_events = vec![safe];
        assert!(!contains_cut_anchor(
            &safe_events,
            anchor.chain_seq,
            anchor.event_hash.as_deref().unwrap(),
        ));
        assert!(!contains_cut_anchor(&safe_events, 3, &"f".repeat(64)));
    }

    #[test]
    fn execution_event_scope_prioritizes_anchor_owner_and_limits_cut_to_its_chain() {
        let roots = BTreeMap::from([
            ("T-a".to_string(), "T-root".to_string()),
            ("T-b".to_string(), "T-root".to_string()),
            ("T-c".to_string(), "T-other".to_string()),
        ]);
        let live = prioritized_execution_threads(&roots, "T-b", None).unwrap();
        assert_eq!(live[0], ("T-root".to_string(), "T-b".to_string()));
        assert_eq!(live.len(), 3);
        let cut = prioritized_execution_threads(&roots, "T-b", Some("T-root")).unwrap();
        assert_eq!(cut[0], ("T-root".to_string(), "T-b".to_string()));
        assert_eq!(cut.len(), 2);
        assert!(cut.iter().all(|(root, _)| root == "T-root"));
        assert!(prioritized_execution_threads(&roots, "T-b", Some("T-other")).is_err());
    }

    #[test]
    fn execution_event_scope_merges_interleaved_signed_thread_pages_by_chain_sequence() {
        let mut sibling = event(2, "graph_step_completed", json!({}));
        sibling.thread_id = "T-sibling".to_string();
        let mut events = vec![
            sibling,
            event(3, "graph_completed", json!({})),
            event(1, "graph_started", json!({})),
        ];
        sort_execution_scope_events(&mut events);
        assert_eq!(
            events
                .iter()
                .map(|event| event.chain_seq)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn execution_replay_budget_charges_omitted_candidates_before_projection() {
        let mut budget = ExecutionReplayBudget::default();
        budget.charge(MAX_EVENTS_PER_THREAD, 1024).unwrap();
        budget.charge(MAX_EVENTS_PER_THREAD, 1024).unwrap();
        assert_eq!(
            budget.remaining_events(),
            MAX_EVENTS_TOTAL - 2 * MAX_EVENTS_PER_THREAD
        );
        budget
            .charge(MAX_EVENTS_TOTAL - 2 * MAX_EVENTS_PER_THREAD, 1024)
            .unwrap();
        assert_eq!(budget.remaining_events(), 0);
        assert!(budget.charge(1, 1).is_err());

        let mut bytes = ExecutionReplayBudget::default();
        bytes
            .charge(0, MAX_EVENT_REPLAY_TOTAL_BYTES - MAX_EVENT_REPLAY_BYTES + 1)
            .unwrap();
        assert!(bytes.remaining_bytes() < MAX_EVENT_REPLAY_BYTES);
    }

    fn state_anchor_event(chain_seq: i64, payload: Value) -> PersistedEventRecord {
        event(
            chain_seq,
            ryeos_state::event_types::MILESTONE,
            json!({
                "kind": "state_anchor",
                "payload": payload,
                "subject": {
                    "kind": "graph",
                    "graph_run_id": "G-test",
                    "definition_ref": "graph:test/solve",
                    "effective_definition_digest": "d".repeat(64),
                    "node": "solve",
                    "step": 3,
                },
            }),
        )
    }

    fn event_with(event_type: &str, payload: Value) -> PersistedEventRecord {
        PersistedEventRecord {
            event_id: 0,
            event_hash: None,
            chain_root_id: String::new(),
            chain_seq: 0,
            thread_id: String::new(),
            thread_seq: 0,
            event_type: event_type.to_string(),
            storage_class: "indexed".to_string(),
            ts: "t".to_string(),
            prev_chain_event_hash: None,
            prev_thread_event_hash: None,
            payload,
        }
    }

    #[test]
    fn the_shipped_attribute_config_names_the_graph_fields_views_read() {
        let policy = EventAttributePolicy::shipped();
        for key in [
            "node",
            "step",
            "attempt",
            "iteration",
            "status",
            "child_thread_id",
        ] {
            assert!(policy.attributes.iter().any(|name| name == key), "{key}");
        }
        assert!(
            policy
                .inline_payload_events
                .iter()
                .any(|name| name == ryeos_state::event_types::MILESTONE)
        );
    }

    #[test]
    fn only_the_configured_payload_fields_reach_a_view() {
        let policy = EventAttributePolicy {
            attributes: vec!["step".to_string()],
            inline_payload_events: vec!["milestone".to_string()],
        };
        let kept = bounded_event_attributes(
            &event_with("graph_step_started", json!({"step": 3, "secret": "x"})),
            &policy,
        )
        .unwrap();
        assert_eq!(kept["step"], json!(3));
        assert!(kept.get("secret").is_none());
        assert!(kept.get("payload").is_none(), "not an inline-payload event");
        let inline = bounded_event_attributes(
            &event_with("milestone", json!({"payload": {"a": 1}})),
            &policy,
        )
        .unwrap();
        assert!(inline.get("payload").is_some());
    }

    #[test]
    fn an_attribute_config_that_could_overwrite_the_readers_own_fields_is_refused() {
        let bad = |attributes: Value| {
            EventAttributePolicy::from_config(
                json!({"attributes": attributes, "inline_payload_events": []}),
            )
            .is_err()
        };
        assert!(bad(json!(["event_type"])));
        assert!(bad(json!(["thread"])));
        assert!(bad(json!(["payload"])));
        assert!(bad(json!(["step", "step"])));
        assert!(bad(json!([""])));
        assert!(bad(json!(["x".repeat(65)])));
        assert!(EventAttributePolicy::from_config(json!({"attributes": []})).is_err());
        assert!(
            EventAttributePolicy::from_config(
                json!({"attributes": ["step"], "inline_payload_events": [], "other": 1})
            )
            .is_err(),
            "unknown fields are refused"
        );
    }

    fn assembler() -> ExecutionAssembler {
        let mut assembler = ExecutionAssembler::new(
            FieldFactSubject {
                kind: "thread".to_string(),
                id: "T-root".to_string(),
                definition_ref: None,
                effective_definition_digest: None,
            },
            EventAttributePolicy::shipped(),
        );
        assembler
            .thread_facets
            .insert("T-root".to_string(), BTreeMap::new());
        assembler
    }

    fn live_dispatch(byte: char) -> ryeos_runtime::callback_contract::RuntimeDispatchEvidence {
        ryeos_runtime::callback_contract::RuntimeDispatchEvidence {
            source: ryeos_runtime::callback_contract::RuntimeDispatchSource::Executed,
            effect_class: ryeos_runtime::callback_contract::RuntimeDispatchEffectClass::Live,
            action_digest: byte.to_string().repeat(64),
            effect_identity: None,
            publication:
                ryeos_runtime::callback_contract::RuntimeDispatchPublication::NotApplicable,
            record_hash: None,
            replayed_from: None,
            result_projection:
                ryeos_runtime::callback_contract::DispatchResultProjection::DispatchedSubject,
        }
    }

    #[test]
    fn fan_in_emits_one_thread_entity_and_every_parent_relation() {
        let tree = ryeos_app::thread_lifecycle::ExecutionTreeResult {
            root_thread_id: Some("T-root".to_string()),
            threads: vec![
                tree_view("T-root", None, "root", 0, true),
                tree_view("T-resumed-parent", Some("T-root"), "spawned", 3, true),
                tree_view("T-suspended-parent", Some("T-root"), "spawned", 2, true),
                tree_view(
                    "T-shared-child",
                    Some("T-resumed-parent"),
                    "spawned",
                    4,
                    false,
                ),
                tree_view(
                    "T-shared-child",
                    Some("T-suspended-parent"),
                    "follow",
                    3,
                    true,
                ),
            ],
            truncated: false,
        };
        let mut assembler = assembler();
        assembler.add_tree(&tree, None).expect("assemble fan-in");
        let document = assembler.finish().expect("finish field facts");

        let shared = document
            .entities
            .iter()
            .filter(|entity| entity.id == "thread:T-shared-child")
            .collect::<Vec<_>>();
        assert_eq!(shared.len(), 1);
        assert_eq!(
            shared[0].parent_id.as_deref(),
            Some("thread:T-suspended-parent")
        );
        assert_eq!(shared[0].attributes["tree"]["depth"], 3);
        assert_eq!(shared[0].attributes["tree"]["relation"], "follow");
        assert_eq!(shared[0].attributes["tree"]["path_count"], 2);
        assert_eq!(shared[0].attributes["tree"]["parent_count"], 2);
        assert_eq!(shared[0].attributes["tree"]["has_children"], true);

        let parent_relations = document
            .relations
            .iter()
            .filter(|relation| relation.target_id == "thread:T-shared-child")
            .map(|relation| (relation.kind.as_str(), relation.source_id.as_str()))
            .collect::<BTreeSet<_>>();
        assert_eq!(
            parent_relations,
            BTreeSet::from([
                ("follow", "thread:T-suspended-parent"),
                ("spawned", "thread:T-resumed-parent"),
            ])
        );
    }

    #[test]
    fn repeated_steps_and_retry_attempts_keep_occurrence_identity() {
        let mut assembler = assembler();
        for (seq, event_type, step, attempt) in [
            (1, "graph_step_started", 4, None),
            (2, "graph_step_completed", 4, None),
            (3, "graph_step_started", 5, None),
            (4, "graph_node_retry", 5, Some(1)),
            (5, "graph_step_completed", 5, None),
        ] {
            let mut payload = json!({
                "graph_run_id": "G-1",
                "definition_ref": "graph:test/build",
                "effective_definition_digest": "d".repeat(64),
                "node": "repeat",
                "step": step,
                "status": "ok",
            });
            if let Some(attempt) = attempt {
                payload["attempt"] = json!(attempt);
            }
            assembler
                .add_event(event(seq, event_type, payload))
                .unwrap();
        }
        let facts = assembler.finish().unwrap();
        let ids = facts
            .entities
            .iter()
            .filter(|entity| entity.kind == "occurrence")
            .map(|entity| entity.id.as_str())
            .collect::<BTreeSet<_>>();
        assert!(ids.contains("occurrence:T-root:G-1:4:0:0"));
        assert!(ids.contains("occurrence:T-root:G-1:5:0:0"));
        assert!(ids.contains("occurrence:T-root:G-1:5:1:0"));
    }

    #[test]
    fn occurrence_projection_returns_only_exact_direct_evidence_and_coverage() {
        let mut assembler = assembler();
        assembler
            .add_event(event(
                1,
                ryeos_state::event_types::GRAPH_STEP_STARTED,
                json!({
                    "graph_run_id": "G-exact",
                    "definition_ref": "graph:test/exact",
                    "effective_definition_digest": "d".repeat(64),
                    "node": "build",
                    "step": 2,
                }),
            ))
            .unwrap();
        let facts = assembler.finish().unwrap();
        let projected =
            project_occurrence(facts.clone(), "occurrence:T-root:G-exact:2:0:0").unwrap();
        assert_eq!(projected["occurrence"].as_array().unwrap().len(), 1);
        assert_eq!(
            projected["occurrence"][0]["id"],
            "occurrence:T-root:G-exact:2:0:0"
        );
        assert_eq!(projected["coverage"][0]["state"], "complete");
        assert!(
            projected["relations"]
                .as_array()
                .unwrap()
                .iter()
                .all(|relation| {
                    relation["source_id"] == "occurrence:T-root:G-exact:2:0:0"
                        || relation["target_id"] == "occurrence:T-root:G-exact:2:0:0"
                })
        );
        let evidence = projected["evidence"].as_array().unwrap();
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0]["kind"], "event");
        assert!(
            evidence
                .iter()
                .all(|entity| { entity["kind"] != "graph_run" && entity["kind"] != "graph_node" })
        );
        let mut warned = facts.clone();
        warned.warnings.push(json!({"code": "history_unavailable"}));
        let projected = project_occurrence(warned, "occurrence:T-root:G-exact:2:0:0").unwrap();
        assert_eq!(projected["coverage"][0]["state"], "warnings");
        assert_eq!(projected["coverage"][0]["warning_count"], 1);

        let mut truncated = facts;
        truncated.truncated = true;
        let projected = project_occurrence(truncated, "occurrence:T-root:G-exact:2:0:0").unwrap();
        assert_eq!(projected["coverage"][0]["state"], "truncated");
    }

    #[test]
    fn absent_occurrence_is_an_explicit_conflict() {
        let error = project_occurrence(assembler().finish().unwrap(), "occurrence:missing")
            .expect_err("absence must not become an empty successful inspector");
        assert!(format!("{error:#}").contains("not present in the authorized execution"));
    }

    #[test]
    fn occurrence_absence_does_not_hide_incomplete_coverage() {
        let mut facts = assembler().finish().unwrap();
        facts.warnings.push(json!({"code": "history_unavailable"}));
        let error = project_occurrence(facts, "occurrence:missing").unwrap_err();
        assert!(format!("{error:#}").contains("coverage carrying warnings"));

        let mut facts = assembler().finish().unwrap();
        facts.truncated = true;
        let error = project_occurrence(facts, "occurrence:missing").unwrap_err();
        assert!(format!("{error:#}").contains("truncated execution coverage"));
    }

    #[test]
    fn partial_history_stays_visible_without_fabricating_a_missing_receipt() {
        let mut assembler = assembler();
        assembler
            .add_event(event(
                1,
                ryeos_state::event_types::GRAPH_STEP_STARTED,
                json!({
                    "graph_run_id": "G-partial",
                    "definition_ref": "graph:test/partial",
                    "effective_definition_digest": "d".repeat(64),
                    "node": "unfinished",
                    "step": 7,
                }),
            ))
            .unwrap();
        let facts = assembler.finish().unwrap();
        let occurrence = facts
            .entities
            .iter()
            .find(|entity| entity.id == "occurrence:T-root:G-partial:7:0:0")
            .expect("the durable started occurrence remains visible");
        assert_eq!(occurrence.status.as_deref(), Some("running"));
        assert!(occurrence.event_ref.is_some());
        assert!(facts.entities.iter().any(|entity| entity.kind == "event"));
        assert!(
            facts.entities.iter().all(|entity| entity.kind != "receipt"),
            "absence must remain absence; the projection cannot invent a receipt"
        );
    }

    #[test]
    fn malformed_or_partial_graph_identity_degrades_to_identityless_events() {
        let mut malformed = assembler();
        malformed
            .add_event(event(
                1,
                ryeos_state::event_types::GRAPH_STEP_STARTED,
                json!({
                    "graph_run_id": "G-invalid",
                    "definition_ref": "graph:test/invalid",
                    "effective_definition_digest": "not-a-digest",
                    "node": "start",
                    "step": 0,
                }),
            ))
            .unwrap();
        let malformed = malformed.finish().unwrap();
        assert!(malformed.entities.iter().any(|entity| {
            entity.kind == "event"
                && entity.effective_definition_digest.is_none()
                && entity.attributes.get("graph_identity_error").is_some()
        }));
        assert!(malformed.warnings.iter().any(|warning| {
            warning["code"] == "malformed_graph_identity"
                && warning["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("effective digest is invalid"))
        }));

        let mut partial = assembler();
        partial
            .add_event(event(
                1,
                ryeos_state::event_types::GRAPH_STEP_STARTED,
                json!({
                    "graph_run_id": "G-partial",
                    "definition_ref": "graph:test/partial",
                    "node": "start",
                    "step": 0,
                }),
            ))
            .unwrap();
        let partial = partial.finish().unwrap();
        assert!(partial.warnings.iter().any(|warning| {
            warning["code"] == "malformed_graph_identity"
                && warning["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("partial identity"))
        }));
    }

    #[test]
    fn ordinary_event_projection_is_allowlisted_and_does_not_leak_ambient_values() {
        let mut assembler = assembler();
        assembler
            .add_event(event(
                1,
                ryeos_state::event_types::GRAPH_STEP_STARTED,
                json!({
                    "graph_run_id": "G-redaction",
                    "definition_ref": "graph:test/redaction",
                    "effective_definition_digest": "d".repeat(64),
                    "node": "safe",
                    "step": 1,
                    "api_key": "never-project-this-value",
                    "authorization": {"bearer": "also-secret"},
                }),
            ))
            .unwrap();
        let encoded = serde_json::to_string(&assembler.finish().unwrap()).unwrap();
        assert!(!encoded.contains("never-project-this-value"));
        assert!(!encoded.contains("also-secret"));
        assert!(!encoded.contains("api_key"));
        assert!(!encoded.contains("authorization"));
    }

    #[test]
    fn receipt_dispatch_evidence_is_validated_and_malformed_values_are_isolated() {
        let mut assembler = assembler();
        let unary = live_dispatch('a');
        let fanout = live_dispatch('b');
        assembler
            .add_artifact(
                "T-root",
                ThreadArtifactRecord {
                    artifact_id: 1,
                    artifact_type: "graph_node_receipt".to_owned(),
                    uri: "graph://runs/G-test/node-receipts/1".to_owned(),
                    content_hash: Some("c".repeat(64)),
                    metadata: Some(json!({
                        "dispatch": unary,
                        "fanout": {"dispatches": [fanout, {"source": "forged"}]},
                    })),
                },
            )
            .unwrap();
        let facts = assembler.finish().unwrap();
        let receipt = facts
            .entities
            .iter()
            .find(|entity| entity.id == "artifact:T-root:1")
            .expect("receipt fact");

        assert_eq!(
            receipt.attributes["dispatch"]["action_digest"],
            "a".repeat(64)
        );
        assert_eq!(
            receipt.attributes["fanout_dispatches"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );
        assert!(
            facts
                .warnings
                .iter()
                .any(|warning| { warning["code"] == "malformed_graph_receipt_fanout_dispatch" })
        );
    }

    #[test]
    fn anchor_contract_and_manifest_status_are_independent() {
        assert_eq!(
            anchor_status(
                state_anchor_event(
                    1,
                    json!({
                        "schema_version": 3,
                        "label": "state",
                        "state_digest": format!("sha256:{}", "a".repeat(64)),
                        "manifest_ref": format!("cas:{}", "a".repeat(64)),
                        "runtime": {"kind": "test"},
                        "metadata": {"domain.kind": "opaque"}
                    })
                )
                .payload
            ),
            (
                FieldAnchorConformance::Contract,
                FieldManifestVerification::NotChecked
            )
        );
        assert_eq!(
            anchor_status(json!({
                "kind": "state_anchor",
                "payload": {"label": "state"}
            })),
            (
                FieldAnchorConformance::Malformed,
                FieldManifestVerification::NotProvided
            )
        );

        let mut predecessor = state_anchor_event(
            1,
            json!({
                "schema_version": 3,
                "label": "state",
                "state_digest": format!("sha256:{}", "a".repeat(64)),
                "manifest_ref": format!("cas:{}", "a".repeat(64)),
                "runtime": {},
                "metadata": {}
            }),
        );
        predecessor.payload["payload"]["schema_version"] = json!(2);
        assert_eq!(
            anchor_status(predecessor.payload),
            (
                FieldAnchorConformance::Malformed,
                FieldManifestVerification::NotChecked
            )
        );
    }

    #[test]
    fn authoritative_manifest_verification_resolves_the_complete_cas_closure() {
        let temp = tempfile::tempdir().unwrap();
        let cas = lillux::CasStore::new(temp.path().join("cas"));
        let restore_value = json!({"contract": "opaque.restore.v1", "value": [1, 2, 3]});
        let restore_bytes = lillux::canonical_json(&restore_value).unwrap().into_bytes();
        let restore = cas.put_blob(&restore_bytes).unwrap();
        let input = cas.put_blob(b"exact engine input").unwrap();
        let manifest = ryeos_state::objects::StateManifest::new(
            "opaque.restore.v1".to_string(),
            "T-root".to_string(),
            "T-root".to_string(),
            ryeos_state::objects::StateManifestBlob {
                name: "restore".to_string(),
                media_type: "application/json".to_string(),
                blob_hash: restore.hash,
                size_bytes: restore_bytes.len() as u64,
            },
            vec![ryeos_state::objects::StateManifestBlob {
                name: "engine".to_string(),
                media_type: "application/octet-stream".to_string(),
                blob_hash: input.hash,
                size_bytes: b"exact engine input".len() as u64,
            }],
        )
        .unwrap();
        let manifest_hash = cas.store_object(&manifest.to_value()).unwrap();
        let payload = json!({
            "schema_version": 3,
            "label": "state",
            "state_digest": format!("sha256:{manifest_hash}"),
            "manifest_ref": format!("cas:{manifest_hash}"),
            "runtime": {"kind": "opaque"},
            "metadata": {}
        });
        let anchor_event = state_anchor_event(1, payload);
        assert_eq!(
            anchor_status_with_verifier(&anchor_event, Some(&cas)),
            (
                FieldAnchorConformance::Contract,
                FieldManifestVerification::Verified,
                None
            )
        );

        let mut fabricated = anchor_event;
        fabricated.payload["payload"]["state_digest"] = json!(format!("sha256:{}", "f".repeat(64)));
        assert_eq!(
            anchor_status_with_verifier(&fabricated, Some(&cas)),
            (
                FieldAnchorConformance::Malformed,
                FieldManifestVerification::NotChecked,
                None
            )
        );
    }

    #[test]
    fn malformed_manifest_closure_is_reported_as_failed_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let cas = lillux::CasStore::new(temp.path().join("cas"));
        let absent_hash = "a".repeat(64);
        let manifest = ryeos_state::objects::StateManifest::new(
            "opaque.restore.v1".to_string(),
            "T-root".to_string(),
            "T-root".to_string(),
            ryeos_state::objects::StateManifestBlob {
                name: "restore".to_string(),
                media_type: "application/json".to_string(),
                blob_hash: absent_hash,
                size_bytes: 2,
            },
            Vec::new(),
        )
        .unwrap();
        let manifest_hash = cas.store_object(&manifest.to_value()).unwrap();
        let payload = json!({
            "schema_version": 3,
            "label": "state",
            "state_digest": format!("sha256:{manifest_hash}"),
            "manifest_ref": format!("cas:{manifest_hash}"),
            "runtime": {"kind": "opaque"},
            "metadata": {}
        });
        let anchor_event = state_anchor_event(1, payload);
        let (conformance, verification, error) =
            anchor_status_with_verifier(&anchor_event, Some(&cas));
        assert_eq!(conformance, FieldAnchorConformance::Contract);
        assert_eq!(verification, FieldManifestVerification::Failed);
        assert!(error.unwrap().contains("restore blob is missing"));
    }

    #[test]
    fn manifest_verification_is_memoized_and_capped_per_document() {
        let temp = tempfile::tempdir().unwrap();
        let cas = lillux::CasStore::new(temp.path().join("cas"));
        let mut assembler = assembler();
        let mut final_status = None;
        for index in 0..=MAX_MANIFEST_VERIFICATIONS {
            let digest = format!("{index:064x}");
            let payload = json!({
                "schema_version": 3,
                "label": "state",
                "state_digest": format!("sha256:{digest}"),
                "manifest_ref": format!("cas:{digest}"),
                "runtime": {"kind": "opaque"},
                "metadata": {}
            });
            let anchor_event = state_anchor_event(index as i64 + 1, payload);
            final_status = Some(assembler.anchor_status_cached(&anchor_event, Some(&cas)));
        }
        assert_eq!(
            assembler.manifest_verifications.len(),
            MAX_MANIFEST_VERIFICATIONS
        );
        assert_eq!(
            final_status.unwrap().1,
            FieldManifestVerification::NotChecked
        );
    }

    fn observation_payload(response_hash: &str) -> ryeos_runtime::HookObservationRecordedPayload {
        ryeos_runtime::HookObservationRecordedPayload {
            schema_version: ryeos_runtime::HOOK_OBSERVATION_SCHEMA.to_string(),
            observation_id: format!("hook-observation:{}", "a".repeat(64)),
            dispatch_key: "a".repeat(64),
            occurrence_thread_id: "T-root".to_string(),
            hook: ryeos_runtime::HookEvidenceDescriptor {
                id: "hook:system/evidence".to_string(),
                layer: ryeos_runtime::hooks_loader::HookLayer::Infrastructure,
                event: "graph_step_completed".to_string(),
                occurrence: ryeos_runtime::callback::HookDispatchOccurrence::new(
                    "graph",
                    "graph_step_completed",
                    "graph:test/build",
                    "r".repeat(64),
                    "d".repeat(64),
                )
                .with_text_coordinate("graph_run_id", "G-1")
                .with_counter_coordinate("step", 4)
                .with_text_coordinate("node", "build"),
            },
            context_hash: "c".repeat(64),
            response_hash: response_hash.to_string(),
            observation: json!({"kind": "build.step_completed", "payload": {"ok": true}}),
        }
    }

    #[test]
    fn hook_observation_duplicates_fold_and_divergence_fails_closed() {
        let mut folded = assembler();
        let payload = observation_payload(&"b".repeat(64));
        folded
            .add_event(event(
                1,
                ryeos_state::event_types::HOOK_OBSERVATION_RECORDED,
                serde_json::to_value(&payload).unwrap(),
            ))
            .unwrap();
        folded
            .add_event(event(
                2,
                ryeos_state::event_types::HOOK_OBSERVATION_RECORDED,
                serde_json::to_value(&payload).unwrap(),
            ))
            .unwrap();
        let facts = folded.finish().unwrap();
        let observations = facts
            .entities
            .iter()
            .filter(|entity| entity.kind == "hook_observation")
            .collect::<Vec<_>>();
        assert_eq!(observations.len(), 1);
        assert_eq!(
            observations[0].attributes["duplicate_events"]
                .as_array()
                .map(Vec::len),
            Some(2)
        );
        assert!(facts.entities.iter().any(|entity| {
            entity.id == "occurrence:T-root:G-1:4:0:0" && entity.kind == "occurrence"
        }));

        let mut divergent = assembler();
        divergent
            .add_event(event(
                1,
                ryeos_state::event_types::HOOK_OBSERVATION_RECORDED,
                serde_json::to_value(&payload).unwrap(),
            ))
            .unwrap();
        let changed = observation_payload(&"e".repeat(64));
        let error = divergent
            .add_event(event(
                2,
                ryeos_state::event_types::HOOK_OBSERVATION_RECORDED,
                serde_json::to_value(changed).unwrap(),
            ))
            .expect_err("same observation identity with changed bytes must fail");
        assert!(error.to_string().contains("divergent durable duplicates"));
    }

    fn project_observation_payload(
        payload: Value,
    ) -> ryeos_state::ProjectObservationRecordedPayload {
        let source_definition_ref = "graph:example/campaign".to_string();
        let source_effective_definition_digest = "d".repeat(64);
        let namespace = "example.classification".to_string();
        let stable_id = "classification:game-1".to_string();
        let canonical = lillux::canonical_json(&payload).unwrap();
        ryeos_state::ProjectObservationRecordedPayload {
            schema_version: ryeos_state::PROJECT_OBSERVATION_SCHEMA.to_string(),
            observation_id: ryeos_state::project_observation_id(
                "T-root",
                &source_definition_ref,
                &source_effective_definition_digest,
                &namespace,
                &stable_id,
            )
            .unwrap(),
            namespace,
            stable_id,
            source_definition_ref,
            source_effective_definition_digest,
            occurrence: ryeos_state::ProjectObservationOccurrence {
                graph_run_id: "G-campaign".to_string(),
                node: "classify".to_string(),
                step: 7,
            },
            payload_fingerprint: lillux::sha256_hex(canonical.as_bytes()),
            payload,
        }
    }

    #[test]
    fn project_observation_projects_one_stable_selectable_entity() {
        let mut assembler = assembler();
        let payload = project_observation_payload(json!({
            "status": "accepted",
            "metrics": {"confidence": 0.95},
        }));
        let observation_id = payload.observation_id.clone();
        assembler
            .add_event(event(
                1,
                ryeos_state::event_types::PROJECT_OBSERVATION_RECORDED,
                serde_json::to_value(payload).unwrap(),
            ))
            .unwrap();
        let facts = assembler.finish().unwrap();

        let observations = facts
            .entities
            .iter()
            .filter(|entity| entity.kind == "project_observation")
            .collect::<Vec<_>>();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].id, observation_id);
        assert_eq!(observations[0].status.as_deref(), Some("accepted"));
        assert_eq!(observations[0].parent_id.as_deref(), Some("thread:T-root"));
        assert!(facts.entities.iter().any(|entity| {
            entity.id == "occurrence:T-root:G-campaign:7:0:0" && entity.kind == "occurrence"
        }));
        assert!(facts.relations.iter().any(|relation| {
            relation.kind == "observes"
                && relation.source_id == observation_id
                && relation.target_id == "occurrence:T-root:G-campaign:7:0:0"
        }));
        assert!(facts.relations.iter().any(|relation| {
            relation.kind == "records"
                && relation.target_id == observation_id
                && relation.source_id.starts_with("event:T-root:1:")
        }));
        assert_eq!(facts.metrics.len(), 1);
    }

    #[test]
    fn project_observation_duplicate_folding_and_divergence_are_explicit() {
        let mut folded = assembler();
        let payload = project_observation_payload(json!({"status": "accepted"}));
        for seq in [1, 2] {
            folded
                .add_event(event(
                    seq,
                    ryeos_state::event_types::PROJECT_OBSERVATION_RECORDED,
                    serde_json::to_value(&payload).unwrap(),
                ))
                .unwrap();
        }
        let facts = folded.finish().unwrap();
        let projected = facts
            .entities
            .iter()
            .find(|entity| entity.kind == "project_observation")
            .expect("project observation entity");
        assert_eq!(
            projected.attributes["duplicate_events"]
                .as_array()
                .map(Vec::len),
            Some(2)
        );

        let mut divergent = assembler();
        divergent
            .add_event(event(
                1,
                ryeos_state::event_types::PROJECT_OBSERVATION_RECORDED,
                serde_json::to_value(&payload).unwrap(),
            ))
            .unwrap();
        let mut changed = payload;
        changed.payload = json!({"status": "rejected"});
        changed.payload_fingerprint =
            lillux::sha256_hex(lillux::canonical_json(&changed.payload).unwrap().as_bytes());
        let error = divergent
            .add_event(event(
                2,
                ryeos_state::event_types::PROJECT_OBSERVATION_RECORDED,
                serde_json::to_value(changed).unwrap(),
            ))
            .expect_err("divergent stable project observation must fail closed");
        assert!(error.to_string().contains("divergent durable duplicates"));
    }

    fn provider_observation_payload(
        turn: u32,
        source: ryeos_state::ProviderCallObservationSource,
        publication: ryeos_state::ProviderCallObservationPublication,
        replayed_from: Option<ryeos_state::ProviderCallReplaySource>,
    ) -> ryeos_state::ProviderCallObservationRecordedPayload {
        let effect_coordinate_digest = "a".repeat(64);
        let answer_digest = "b".repeat(64);
        let record_hash = "c".repeat(64);
        let observation_id = ryeos_state::provider_call_observation_id(
            "T-root",
            "T-root",
            turn,
            1,
            &effect_coordinate_digest,
            source,
            &answer_digest,
            &record_hash,
            publication,
            replayed_from.as_ref(),
        )
        .unwrap();
        ryeos_state::ProviderCallObservationRecordedPayload {
            schema_version: ryeos_state::PROVIDER_CALL_OBSERVATION_SCHEMA.to_string(),
            observation_id,
            turn,
            attempt_number: 1,
            effect_coordinate_digest,
            source,
            answer_digest,
            record_hash,
            publication,
            replayed_from,
        }
    }

    #[test]
    fn provider_call_observations_keep_bank_and_replay_distinct_from_the_shared_record() {
        let mut assembler = assembler();
        let executed = provider_observation_payload(
            1,
            ryeos_state::ProviderCallObservationSource::Executed,
            ryeos_state::ProviderCallObservationPublication::Inserted,
            None,
        );
        let replay = provider_observation_payload(
            1,
            ryeos_state::ProviderCallObservationSource::Replay,
            ryeos_state::ProviderCallObservationPublication::NotApplicable,
            Some(ryeos_state::ProviderCallReplaySource {
                produced_by_thread: "T-root".to_string(),
                attempt_id: "attempt-origin".to_string(),
            }),
        );
        for (seq, payload) in [(1, executed), (2, replay)] {
            assembler
                .add_event(event(
                    seq,
                    ryeos_state::event_types::PROVIDER_CALL_OBSERVATION_RECORDED,
                    serde_json::to_value(payload).unwrap(),
                ))
                .unwrap();
        }
        let facts = assembler.finish().unwrap();

        assert_eq!(
            facts
                .entities
                .iter()
                .filter(|entity| entity.kind == "provider_call_observation")
                .count(),
            2
        );
        assert_eq!(
            facts
                .entities
                .iter()
                .filter(|entity| entity.kind == "provider_record")
                .count(),
            1,
            "bank and replay point at one immutable provider record"
        );
        assert_eq!(
            facts
                .entities
                .iter()
                .filter(|entity| entity.kind == "directive_turn")
                .count(),
            1,
            "bank and exact replay share one logical directive turn"
        );
        assert!(facts.entities.iter().any(|entity| {
            entity.kind == "provider_call_observation"
                && entity.status.as_deref() == Some("executed")
                && entity.attributes["publication"] == "inserted"
        }));
        assert!(facts.entities.iter().any(|entity| {
            entity.kind == "provider_call_observation"
                && entity.status.as_deref() == Some("replay")
                && entity.attributes["replayed_from"]["attempt_id"] == "attempt-origin"
        }));
        assert_eq!(
            facts
                .relations
                .iter()
                .filter(|relation| relation.kind == "evidences")
                .count(),
            2
        );
    }

    #[test]
    fn malformed_hook_event_degrades_without_losing_the_document() {
        let mut assembler = assembler();
        assembler
            .add_event(event(
                1,
                ryeos_state::event_types::HOOK_OBSERVATION_RECORDED,
                json!({"schema_version": "not-the-hook-schema"}),
            ))
            .unwrap();
        let facts = assembler.finish().unwrap();
        assert!(facts.entities.iter().any(|entity| {
            entity.kind == "event"
                && entity.attributes["event_type"]
                    == ryeos_state::event_types::HOOK_OBSERVATION_RECORDED
        }));
        assert!(facts.warnings.iter().any(|warning| {
            warning.get("code").and_then(Value::as_str) == Some("malformed_hook_observation")
        }));
        assert!(
            facts
                .entities
                .iter()
                .all(|entity| entity.kind != "hook_observation")
        );
    }

    #[test]
    fn hook_occurrence_missing_coordinates_degrades_without_losing_the_document() {
        let mut assembler = assembler();
        let mut payload = observation_payload(&"b".repeat(64));
        payload.hook.occurrence = ryeos_runtime::callback::HookDispatchOccurrence::new(
            "graph",
            "graph_step_completed",
            "graph:test/build",
            "r".repeat(64),
            "d".repeat(64),
        )
        .with_text_coordinate("graph_run_id", "G-1");
        assembler
            .add_event(event(
                1,
                ryeos_state::event_types::HOOK_OBSERVATION_RECORDED,
                serde_json::to_value(&payload).unwrap(),
            ))
            .unwrap();
        let facts = assembler.finish().unwrap();
        assert!(facts.warnings.iter().any(|warning| {
            warning.get("code").and_then(Value::as_str) == Some("malformed_hook_occurrence")
        }));
        assert!(
            facts
                .entities
                .iter()
                .any(|entity| entity.kind == "hook_observation"),
            "observation itself must survive coordinate degradation"
        );
        assert!(
            facts
                .entities
                .iter()
                .all(|entity| entity.kind != "graph_occurrence"),
            "no occurrence may be fabricated without step/node coordinates"
        );
    }

    #[test]
    fn normalized_observation_attachments_remain_domain_opaque() {
        let mut assembler = assembler();
        let mut payload = observation_payload(&"b".repeat(64));
        payload.observation = json!({
            "kind": "example.state_changed",
            "payload": {
                "state_id": "state:2",
                "comparison_key": "display-contract:v1",
                "metadata": {
                    "preview": {
                        "schema_version": "ryeos.ui.indexed_grid.v1",
                        "kind": "indexed_grid",
                        "width": 3,
                        "height": 2,
                        "encoding": "rle-v1",
                        "runs": [[0, 2], [1, 4]],
                        "palette": [
                            {"index": 0, "color": "#000", "glyph": "."},
                            {"index": 1, "color": "#fff", "glyph": "#"}
                        ]
                    }
                },
                "metrics": {
                    "accepted_path_actions": 3,
                    "verified": true,
                    "nested_is_rejected": {"value": 1}
                }
            }
        });
        assembler
            .add_event(event(
                1,
                ryeos_state::event_types::HOOK_OBSERVATION_RECORDED,
                serde_json::to_value(payload).unwrap(),
            ))
            .unwrap();

        let facts = assembler.finish().unwrap();
        assert_eq!(facts.previews.len(), 1);
        assert_eq!(facts.previews[0]["kind"], "indexed_grid");
        assert_eq!(
            facts.previews[0]["entity_id"],
            observation_payload("").observation_id
        );
        assert_eq!(facts.previews[0]["comparison_key"], "display-contract:v1");
        assert_eq!(facts.previews[0]["grid"]["rle"], json!([[0, 2], [1, 4]]));
        assert_eq!(facts.metrics.len(), 2);
        assert!(facts.warnings.iter().any(|warning| {
            warning["code"] == "invalid_observation_metric"
                && warning["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("nested_is_rejected"))
        }));
    }
}
