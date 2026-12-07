use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use super::dto::{RyeosDimensionDto, RyeosFilesDto, RyeosProjectsDto, RyeosThreadsDto};
use super::effect::{RyeosEffect, RyeosEffectKind, RyeosUiError};
use super::event::{RyeosTransportChannel, RyeosTransportFreshness};
use super::view_model::{RyeosMotionEventVm, RyeosNoticeVm, RyeosTone, RyeosViewModel};
use crate::ids::RyeosViewInstanceKey;
use crate::view_set::{FieldCursorScopeState, ViewLocalState, ViewSet};
use std::collections::HashMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrowserSession {
    #[serde(default)]
    pub ui_binding_contract_revision: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub user_principal_id: Option<String>,
    /// All daemon-retained binding authorities admitted into this browser
    /// session. Mounts select one exact attachment; list order has no meaning.
    #[serde(default)]
    pub binding_attachments: Vec<super::binding::UiBindingAttachment>,
    /// Attachment whose signed root authored the launch composition. This
    /// is immutable provenance, not a mutable current/default authority.
    #[serde(default)]
    pub root_attachment_id: String,
    /// Exact session-retained presentation memberships. Membership does not
    /// imply an active producer; a document must explicitly claim its seat.
    pub presentations: Vec<super::binding::UiPresentationMembership>,
    #[serde(default)]
    pub events_url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BrowserViewport {
    pub width: u32,
    pub height: u32,
    pub device_pixel_ratio: f32,
}

impl Default for BrowserViewport {
    fn default() -> Self {
        Self {
            width: 0,
            height: 0,
            device_pixel_ratio: 1.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosEnvelope {
    pub schema_version: String,
    pub generation: u64,
    pub view_model: RyeosViewModel,
    pub effects: Vec<RyeosEffect>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RyeosFilters {
    pub items_query: String,
    pub items_kind: String,
    pub services_query: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosFilesState {
    pub root: String,
    pub path: String,
}

impl Default for RyeosFilesState {
    fn default() -> Self {
        Self {
            root: "project_ai".to_string(),
            path: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosNotice {
    pub id: String,
    pub message: String,
    pub tone: RyeosTone,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RyeosFocusTarget {
    MountedView { instance_key: RyeosViewInstanceKey },
    ViewSetTile { tile_id: String },
}

/// Buffer state only — ephemera, never braided. Where text LANDS is the
/// `input.route` facet on the seat braid (`ui::seat`), not a field
/// here.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RyeosInputState {
    pub text: String,
    pub cursor: usize,
    /// For a cyclable live filter: which declared field the buffer currently
    /// targets (index into `feeds.fields`). 0 for single-field inputs.
    #[serde(default)]
    pub filter_field: usize,
}

impl RyeosInputState {
    pub(crate) fn validate_retained_binding(
        &self,
        key: &InputBufferKey,
        descriptor: &super::binding::UiBindingAttachment,
    ) -> Result<(), String> {
        let limit = descriptor.binding_request_bounds.max_input_bytes;
        if limit == 0
            || u64::try_from(self.text.len()).map_err(|_| "draft byte length overflow")? > limit
            || self.cursor > self.text.len()
            || !self.text.is_char_boundary(self.cursor)
        {
            return Err(
                "retained draft exceeds destination input bound or has invalid cursor".into(),
            );
        }
        let binding = super::binding_context::RetainedUiBindingAttachment::from_descriptor(
            descriptor.clone(),
        )
        .map_err(|_| "retained draft has invalid destination descriptor")?;
        if binding
            .views
            .get(&key.view_ref)
            .and_then(|view| view.input.as_ref())
            .is_none_or(|input| input.id != key.input_id)
        {
            return Err("retained draft has no exact destination input declaration".into());
        }
        Ok(())
    }

    pub fn insert_char(&mut self, ch: char) {
        let cursor = clamp_to_char_boundary(&self.text, self.cursor);
        self.text.insert(cursor, ch);
        self.cursor = cursor + ch.len_utf8();
    }

    pub fn delete_before_cursor(&mut self) {
        let cursor = clamp_to_char_boundary(&self.text, self.cursor);
        if cursor == 0 {
            return;
        }
        let prev = self.text[..cursor]
            .char_indices()
            .last()
            .map(|(index, _)| index)
            .unwrap_or(0);
        self.text.drain(prev..cursor);
        self.cursor = prev;
    }

    pub fn set_text(&mut self, text: String, cursor: usize) {
        self.text = text;
        self.cursor = clamp_to_char_boundary(&self.text, cursor);
    }

    pub fn clear(&mut self) {
        self.text.clear();
        self.cursor = 0;
    }
}

fn clamp_to_char_boundary(value: &str, cursor: usize) -> usize {
    let mut cursor = cursor.min(value.len());
    while cursor > 0 && !value.is_char_boundary(cursor) {
        cursor -= 1;
    }
    cursor
}

fn patch_thread_record(
    record: &mut serde_json::Value,
    thread_id: &str,
    status: &str,
    updated_at: &str,
) -> bool {
    let serde_json::Value::Object(map) = record else {
        return false;
    };
    if map.get("thread_id").and_then(serde_json::Value::as_str) != Some(thread_id) {
        return false;
    }
    let current = map.get("updated_at").and_then(serde_json::Value::as_str);
    if current.is_some_and(|current| current > updated_at) {
        return false;
    }
    let unchanged = map.get("status").and_then(serde_json::Value::as_str) == Some(status)
        && current == Some(updated_at);
    if unchanged {
        return false;
    }
    map.insert(
        "status".to_string(),
        serde_json::Value::String(status.to_string()),
    );
    map.insert(
        "updated_at".to_string(),
        serde_json::Value::String(updated_at.to_string()),
    );
    true
}

/// The schemas of the reads whose `rows` are thread lifecycle rows: the
/// thread listing and a thread's execution tree. A closed set.
const THREAD_ROW_SCHEMAS: [&str; 2] = ["ryeos.read.threads.list/v1", "ryeos.read.threads.tree/v1"];

fn patch_thread_collection(
    response: &mut serde_json::Value,
    collection_path: &str,
    thread_id: &str,
    status: &str,
    updated_at: &str,
) -> bool {
    // `rows` is every general read's collection: patch it only in an answer
    // whose rows are thread rows.
    if collection_path == "rows"
        && !response
            .get("schema")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|schema| THREAD_ROW_SCHEMAS.contains(&schema))
    {
        return false;
    }
    let mut collection = response;
    for part in collection_path.split('.') {
        let Some(next) = collection.get_mut(part) else {
            return false;
        };
        collection = next;
    }
    let Some(records) = collection.as_array_mut() else {
        return false;
    };
    let mut changed = false;
    for record in records {
        changed |= patch_thread_record(record, thread_id, status, updated_at);
    }
    changed
}

/// A collection that may hold thread lifecycle rows: the `rows` of a general
/// read, which [`patch_thread_collection`] patches only in a thread listing or
/// tree answer.
fn is_thread_collection(path: Option<&str>) -> bool {
    path == Some("rows")
}

/// Layout-neutral key for a transient input buffer. The buffer belongs to
/// a view instance, not to a placement: the same `view:` rendered twice
/// (two tiles, a tile and a slot) has independent buffer state. The
/// `view_instance_key` is a typed layout address, not a semantic category.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InputBufferKey {
    pub view_instance_key: RyeosViewInstanceKey,
    pub binding_scope: String,
    pub view_ref: String,
    pub input_id: String,
    /// Route identity for a conversation composer. This is absent for filters
    /// and ordinary form inputs. A chain scope deliberately excludes its
    /// moving head thread, so the same draft follows that logical work across
    /// continuation ratchets without leaking to another work item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_scope: Option<String>,
}

/// Exact presentation origin. This fences a renderer event, not a capability:
/// submission still goes through the existing compiled binding and seat route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RyeosInputAddress {
    pub session_id: String,
    pub binding_attachment_id: String,
    pub binding_generation: u64,
    pub binding_digest: String,
    pub owner: RyeosInputOwner,
    pub buffer: InputBufferKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RyeosInputOwner {
    Shared {
        presentation_id: crate::ids::PresentationId,
    },
    Surface {
        presentation_id: crate::ids::PresentationId,
        surface_instance_id: crate::ids::SurfaceInstanceId,
        view_set_id: crate::ids::ViewSetId,
    },
    SurfaceDialog {
        presentation_id: crate::ids::PresentationId,
        surface_instance_id: crate::ids::SurfaceInstanceId,
    },
}

impl InputBufferKey {
    pub fn new(
        view_instance_key: RyeosViewInstanceKey,
        view_ref: impl Into<String>,
        input_id: impl Into<String>,
        descriptor: &super::binding::UiBindingAttachment,
    ) -> Self {
        Self::from_binding_coordinate(
            view_instance_key,
            view_ref,
            input_id,
            &super::binding::UiBindingAttachmentCoordinate {
                binding_attachment_id: descriptor.binding_attachment_id.clone(),
                binding_generation: descriptor.binding_generation,
                binding_digest: descriptor.binding_digest.clone(),
            },
        )
    }

    /// Construct data from an exact coordinate; this does not admit it.
    /// Address validation still compares against the mounted binding owner.
    pub fn from_binding_coordinate(
        view_instance_key: RyeosViewInstanceKey,
        view_ref: impl Into<String>,
        input_id: impl Into<String>,
        binding: &super::binding::UiBindingAttachmentCoordinate,
    ) -> Self {
        Self {
            view_instance_key,
            binding_scope: Self::binding_scope(binding),
            view_ref: view_ref.into(),
            input_id: input_id.into(),
            target_scope: None,
        }
    }

    pub fn scoped_for_input(
        mut self,
        input: &super::content::InputBlock,
        route: &super::seat::InputRoute,
    ) -> Self {
        if input.submits_to_route() {
            self.target_scope = Some(route_draft_scope(route));
        }
        self
    }

    pub fn route_facet_key(&self) -> String {
        super::seat::input_route_facet_key(&self.view_instance_key)
    }

    /// Stable string key for the buffer map (JSON map keys must be
    /// strings). Components are separated by the ASCII unit separator.
    pub fn storage_key(&self) -> String {
        let base = format!(
            "{}\u{1f}{}\u{1f}{}\u{1f}{}",
            self.view_instance_key, self.binding_scope, self.view_ref, self.input_id
        );
        match &self.target_scope {
            Some(scope) => format!("{base}\u{1f}{scope}"),
            None => base,
        }
    }

    /// Closed inverse of the existing draft storage coordinate. Parsing does
    /// not admit the binding or route; callers compare those to the mount owner.
    pub(crate) fn from_storage_key(value: &str) -> Option<Self> {
        let parts = value.split('\u{1f}').collect::<Vec<_>>();
        if !(parts.len() == 4 || parts.len() == 5)
            || parts.iter().any(|part| part.is_empty())
            || parts[1].len() != 64
            || !parts[1]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return None;
        }
        super::composition_operation::view(parts[2]).ok()?;
        let key = Self {
            view_instance_key: RyeosViewInstanceKey::from_canonical(parts[0])?,
            binding_scope: parts[1].to_owned(),
            view_ref: parts[2].to_owned(),
            input_id: parts[3].to_owned(),
            target_scope: parts.get(4).map(|part| (*part).to_owned()),
        };
        (key.storage_key() == value).then_some(key)
    }

    /// Inspect ownership without re-deriving the current route: a mounted
    /// composer can retain drafts for previously selected subjects as well.
    pub fn storage_key_belongs_to(key: &str, instance: &RyeosViewInstanceKey) -> bool {
        key.split_once('\u{1f}')
            .is_some_and(|(owner, _)| owner == instance.as_str())
    }

    pub(crate) fn binding_scope(binding: &super::binding::UiBindingAttachmentCoordinate) -> String {
        super::seat_digest::seat_payload_digest(
            &serde_json::to_value(binding).expect("binding coordinate serializes"),
        )
        .expect("closed binding coordinate has canonical digest")
    }

    pub fn storage_key_matches_view_binding(
        key: &str,
        instance: &RyeosViewInstanceKey,
        view_ref: &str,
        binding: &super::binding::UiBindingAttachmentCoordinate,
    ) -> bool {
        let mut components = key.split('\u{1f}');
        components.next() == Some(instance.as_str())
            && components.next() == Some(Self::binding_scope(binding).as_str())
            && components.next() == Some(view_ref)
    }
}

fn route_draft_scope(route: &super::seat::InputRoute) -> String {
    if let Some(chain_root) = route.chain_root.as_deref() {
        return format!("chain:{chain_root}");
    }
    if let Some(thread) = route.thread.as_deref() {
        return format!("thread:{thread}");
    }
    // Before a chain exists, the complete signed-route projection is the
    // target. Serialization cannot fail for InputRoute's closed value shape;
    // keeping it readable also makes accidental target drift reviewable.
    format!(
        "fresh:{}",
        serde_json::to_string(route).expect("InputRoute serializes")
    )
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosUiState {
    pub filters: RyeosFilters,
    pub files: RyeosFilesState,
    pub motion: Vec<RyeosMotionEventVm>,
    pub loading: BTreeMap<String, bool>,
    pub notices: Vec<RyeosNotice>,
    /// Bounded structured failures keyed by the exact effect coordinate. A
    /// mutation whose outcome is unknown stays distinguishable from a refused
    /// request after its transient notice is gone.
    #[serde(default)]
    pub effect_failures: BTreeMap<u64, RyeosUiError>,
    pub route: Option<String>,
    #[serde(default)]
    pub top_status_visible: bool,
    #[serde(default = "default_true")]
    pub bottom_status_visible: bool,
    /// The attention overlay: open state, selection and the rows it lists.
    #[serde(default)]
    pub overlay: super::view_model::RyeosOverlayVm,
}

impl Default for RyeosUiState {
    fn default() -> Self {
        Self {
            filters: RyeosFilters::default(),
            files: RyeosFilesState::default(),
            motion: Vec::new(),
            loading: BTreeMap::new(),
            notices: Vec::new(),
            effect_failures: BTreeMap::new(),
            route: None,
            // Both status bars start hidden — their content was incoherent
            // and we have nothing settled to put there yet. Toggle-on still
            // works if we decide on content later.
            top_status_visible: false,
            bottom_status_visible: true,
            overlay: Default::default(),
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RyeosDataState {
    pub session: Option<BrowserSession>,
    pub dimension: Option<RyeosDimensionDto>,
    /// The attention queue's counts for the bars, from the surface source with
    /// the `attention` role.
    #[serde(default)]
    pub attention: Option<super::dto::RyeosAttentionDto>,
    /// The signed words for table coverage lines, from the surface source with
    /// the `coverage_wording` role. Absent until read; a coverage line then
    /// reads as unknown rather than showing codes.
    #[serde(default)]
    pub coverage_wording: Option<super::dto::RyeosCoverageWordingDto>,
    /// The principal's stored theme preference, from the surface source with
    /// the `theme_preference` role. Absent until read; the presentation then
    /// follows the platform (`system`).
    #[serde(default)]
    pub theme_preference: Option<String>,
    /// The principal's stored density from the same source. Absent until
    /// read, and when the stored word is outside the closed set; roomy is
    /// then drawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub density: Option<crate::appearance::Density>,
    /// The principal's stored text size from the same source, with the same
    /// absent rule; the default size is then drawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_size: Option<crate::appearance::TextSize>,
    /// The installed themes (palettes, and the Surface grounds the daemon
    /// granted this session) from the same source. Absent until read; the
    /// presentation then carries no palette and a renderer keeps its boot
    /// palette.
    #[serde(default)]
    pub theme_catalogue: Option<crate::theme_preference::ThemeCatalogue>,
    pub projects: Option<RyeosProjectsDto>,
    pub threads: Option<RyeosThreadsDto>,
    pub files: Option<RyeosFilesDto>,
    pub tile_files: HashMap<String, RyeosFilesDto>,
    /// Bound-view source responses, keyed by the canonical source-instance
    /// identity (mounted view host plus channel). The values remain open JSON
    /// projected through view bindings.
    #[serde(default)]
    pub sources: HashMap<String, serde_json::Value>,
    /// Latest failed source fetch per bound view instance. Errors are keyed
    /// exactly like `sources`, cleared when a retry launches or newer data
    /// lands, and rendered only when no usable response exists.
    #[serde(default)]
    pub source_errors: HashMap<String, RyeosUiError>,
    /// Transient projected timeline cache, keyed by the same source key as
    /// `sources`. Rebuilt only when source data lands so scroll keys do not
    /// re-project long transcripts on every frame.
    #[serde(default, skip)]
    pub(crate) timeline_sources: HashMap<String, RyeosTimelineSourceCache>,
    /// Parsed, bounded field documents keyed by source-instance identity.
    /// Rebuilt only when a response is accepted, so local selection/replay
    /// envelopes never deserialize multi-megabyte fact documents again.
    #[serde(default, skip)]
    pub(crate) field_sources: HashMap<String, Result<super::field::FieldFactsDocument, String>>,
    /// Expensive renderer-neutral field projections, keyed by view instance.
    /// Local controls are applied to a cloned base VM and therefore never
    /// rerun joins/rules over the complete accepted fact set.
    #[serde(default, skip)]
    pub(crate) field_projections:
        RefCell<HashMap<RyeosViewInstanceKey, super::field::FieldProjectionCacheEntry>>,
    /// The newest fetch effect id issued for each source key (the current
    /// revalidation target; informational once a floor exists).
    #[serde(default)]
    pub source_epoch: HashMap<String, u64>,
    /// The result id currently STORED per source key. Responses land
    /// MONOTONICALLY against this — a superseded-but-first response still
    /// renders (a refetch cadence faster than the query latency must not
    /// starve the view into a permanent "loading"), while an out-of-order
    /// older response never overwrites a newer one.
    #[serde(default)]
    pub source_stored_epoch: HashMap<String, u64>,
    /// The parameters (without `if_revision`) each source key's stored answer
    /// was fetched with. A `not_modified` reply keeps the stored rows only
    /// for the same request, and `if_revision` is sent only for it.
    #[serde(default)]
    pub source_stored_params: HashMap<String, serde_json::Value>,
    /// Minimum acceptable result id per source key, raised when the key's
    /// SUBJECT changes (lens swap, drill return, selection facet write):
    /// a straggler for the previous subject must never land under the new
    /// one, no matter what is or isn't stored.
    #[serde(default)]
    pub source_floor: HashMap<String, u64>,
    /// Hash of the resolved source ref + params currently assigned to each
    /// source instance. This is the subject identity, independent of whatever
    /// response happens to be cached under it.
    #[serde(default)]
    pub source_subject_fingerprint: HashMap<String, String>,
    /// Exact result of resolving required authored source parameters for each
    /// mounted source key. Kept beside the source subject so renderers do not
    /// repeat facet resolution or infer availability from missing data.
    #[serde(default)]
    pub source_unresolved: HashMap<String, bool>,
    /// Transient live cognition stream for the tailed head thread —
    /// ephemeral deltas accumulated between durable snapshots. Not truth;
    /// the braid snapshot is. Cleared once a fresh snapshot supersedes it.
    #[serde(default)]
    pub live_delta: Option<RyeosLiveDelta>,
    /// The raw-events fetch a timeline entry action is waiting on.
    #[serde(default, skip)]
    pub(crate) pending_timeline_raw: Option<super::timeline::PendingTimelineRaw>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RyeosTimelineSourceCache {
    /// The service items mapped onto entries and fold sections, derived once
    /// when the source response lands rather than rescanned per render frame.
    pub layout: super::timeline::TimelineLayout,
    pub arrivals: Vec<Option<u64>>,
}

// The live cognition buffer type + its accumulation logic live with the rest
// of the thread-execution-stream concern in `super::timeline`.
pub use super::timeline::RyeosLiveDelta;

/// `params` without the `if_revision` the client adds to them.
pub(crate) fn without_if_revision(params: &serde_json::Value) -> serde_json::Value {
    let mut params = params.clone();
    if let Some(fields) = params.as_object_mut() {
        fields.remove("if_revision");
    }
    params
}

impl RyeosDataState {
    /// The signed bound on rows one source shows, if the wording carries one.
    ///
    /// Until the wording has loaded the bound is not known, and a source draws
    /// no rows: a bound that waits for a file does not bound what is drawn.
    /// Loaded wording that states no `source_rows` is an unbounded source.
    pub fn source_row_limit(&self) -> Option<usize> {
        match self.coverage_wording.as_ref() {
            None => Some(0),
            Some(wording) => wording.limits.source_rows,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosRuntimeState {
    pub viewport: BrowserViewport,
    pub now_ms: u64,
    #[serde(default)]
    pub last_tick_ms: u64,
    #[serde(default)]
    pub activity_pulse: f32,
    #[serde(default)]
    pub attention_until_ms: u64,
    /// Renderer-neutral continuity state. Channels are recorded separately so
    /// a lossy hint reconnect cannot masquerade as durable-tail freshness.
    #[serde(default)]
    pub transport: RyeosTransportState,
}

impl Default for RyeosRuntimeState {
    fn default() -> Self {
        Self {
            viewport: BrowserViewport::default(),
            now_ms: 0,
            last_tick_ms: 0,
            activity_pulse: 0.0,
            attention_until_ms: 0,
            transport: RyeosTransportState::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosTransportChannelState {
    pub freshness: RyeosTransportFreshness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RyeosUiError>,
}

impl Default for RyeosTransportChannelState {
    fn default() -> Self {
        Self {
            freshness: RyeosTransportFreshness::Connecting,
            last_observed_at_ms: None,
            error: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosTransportState {
    #[serde(default)]
    pub channels: BTreeMap<RyeosTransportChannel, RyeosTransportChannelState>,
}

impl Default for RyeosTransportState {
    fn default() -> Self {
        Self {
            channels: BTreeMap::from([(
                RyeosTransportChannel::Session,
                // `RyeosCore` is constructed only after the exact session
                // bootstrap succeeds. Pre-bootstrap connecting state belongs
                // to the launcher adapter; once a core exists its session
                // channel starts current.
                RyeosTransportChannelState {
                    freshness: RyeosTransportFreshness::Current,
                    ..RyeosTransportChannelState::default()
                },
            )]),
        }
    }
}

impl RyeosTransportState {
    pub fn overall_freshness(&self) -> RyeosTransportFreshness {
        let session = self
            .channels
            .get(&RyeosTransportChannel::Session)
            .map(|state| state.freshness)
            .unwrap_or(RyeosTransportFreshness::Connecting);
        if session == RyeosTransportFreshness::ExpiredOrRevoked {
            return session;
        }
        if self
            .channels
            .values()
            .any(|state| state.freshness == RyeosTransportFreshness::GapResnapshotRequired)
        {
            return RyeosTransportFreshness::GapResnapshotRequired;
        }
        if session != RyeosTransportFreshness::Current {
            return session;
        }
        match self.channels.get(&RyeosTransportChannel::FocusedTail) {
            Some(state) if state.freshness != RyeosTransportFreshness::Current => state.freshness,
            _ => RyeosTransportFreshness::Current,
        }
    }

    pub fn last_observed_at_ms(&self) -> Option<u64> {
        self.channels
            .values()
            .filter_map(|state| state.last_observed_at_ms)
            .max()
    }
}

#[derive(Debug, Clone, Default)]
pub struct RyeosCore {
    /// Adapter implementation fact only; never an admission or authority grant.
    pub supports_independent_documents: bool,
    pub data: RyeosDataState,
    /// Parsed, retained binding tables keyed by daemon-issued attachment id.
    pub binding_attachments: BTreeMap<String, super::binding_context::RetainedUiBindingAttachment>,
    /// Context used only when inserting a new mount into a view set.
    pub view_set_insertion_attachments: BTreeMap<crate::ids::ViewSetId, String>,
    /// In-flight live pickup of revised items (see `reducer::item_revision`).
    pub(crate) item_revision: super::reducer::item_revision::ItemRevisionState,
    /// Runtime provenance for compositions opened from the personal library.
    /// This maps fresh set identities back to stable template identities so a
    /// later saved set can name cross-set follow relationships without ever
    /// serializing runtime ids.
    pub view_set_template_ids: BTreeMap<crate::ids::ViewSetId, String>,
    /// Immutable launch-composition provenance.
    pub root_attachment_id: String,
    pub ui: RyeosUiState,
    /// Seat braid (engine-local log while the engine holds append
    /// authority; see `ui::seat`). Seat truth — route, selection —
    /// folds from here, never from renderer state.
    pub seat: super::seat::SeatLog,
    pub(crate) presentation_operations: super::admission_operation::PresentationOperationState,
    /// Checked derivative of the exact acknowledged seat prefix, never an authority source.
    pub(crate) acknowledged_composition_cache:
        Option<(usize, super::composition_replay::UiCompositionReplay)>,
    /// Only completed authenticated cold-cut frames, never transport
    /// responses or user-supplied phase hashes. Historical evidence is not a
    /// current writer or fresh pair authorization.
    pub(crate) authenticated_transfer_proofs: BTreeMap<
        String,
        (
            super::transfer_proof_frame::UiTransferProofFrame,
            ryeos_ui_presentation_contract::transfer_state::TransferLifecycleState,
        ),
    >,
    pub(crate) authenticated_cancellation_proofs: BTreeMap<
        String,
        super::transfer_cancellation_proof_frame::UiMoveFreezeCancellationProofFrame,
    >,
    /// Set only after a private paired cold candidate reaches its authenticated
    /// canonical tip. Presence of frames alone is not a completed replay.
    pub(crate) authenticated_reproof_tip: Option<(String, u64)>,
    /// One local contact per operation/action until a fresh authenticated
    /// bootstrap. A response cannot reset this uncertainty fence.
    pub(crate) contacted_transfer_actions: BTreeSet<(String, String)>,
    /// A definite refusal may be retried only after a new completed paired
    /// observation; an unknown contact never enters this set.
    pub(crate) refused_transfer_contacts: BTreeSet<(String, String)>,
    /// Runtime-only mounted-view selection relationships. Reusable layout
    /// preferences intentionally never serialize this map.
    pub selection_attachments:
        BTreeMap<RyeosViewInstanceKey, super::attachment::SelectionAttachment>,
    /// Immutable admitted fallback, rebuilt from the acknowledged seat prefix.
    /// Explicit durable selection (including null) always takes precedence.
    pub(crate) retained_work_selections: BTreeMap<crate::ids::ViewSetId, serde_json::Value>,
    /// Derived only from the acknowledged causal composition history.
    pub(crate) retained_lens_frames:
        BTreeMap<RyeosViewInstanceKey, Vec<super::composition_lens::RetainedLensFrame>>,
    pub(crate) retained_input_routes:
        BTreeMap<RyeosViewInstanceKey, (u64, Option<serde_json::Value>)>,
    pub(crate) retained_lens_labels: BTreeMap<RyeosViewInstanceKey, Option<String>>,
    pub presentation: Option<super::presentation_state::PresentationComposition>,
    /// Draft writes stay inside Core's exact-instance mutation guards. Platform
    /// adapters use the focused input accessors, not a mutable draft registry.
    pub(crate) input_buffers: BTreeMap<String, RyeosInputState>,
    pub focused_input: Option<RyeosViewInstanceKey>,
    pub(crate) dialog_return_focus: Option<RyeosViewInstanceKey>,
    /// The launcher's second stage: the dialog showing it and the view whose
    /// place is being chosen. Local to the open launcher; never persisted.
    pub(crate) launcher_stage: Option<(RyeosViewInstanceKey, String)>,
    /// A rename a command asked for, until a client takes it.
    pub(crate) rename_request: Option<super::view_model::RyeosRenameVm>,
    pub field_query_editing: Option<RyeosViewInstanceKey>,
    pub runtime: RyeosRuntimeState,
    pub pending_effects: BTreeMap<u64, RyeosEffectKind>,
    /// Surface-instance-scoped replay state declared by signed field views.
    /// The storage key combines the mounted surface instance and scope id.
    pub field_cursor_scopes: BTreeMap<String, FieldCursorScopeState>,
    /// Latest hint-driven reconciliation requested while the same source key
    /// already had a fetch in flight. Transient client backpressure: at most
    /// one request runs and one trailing request waits per source.
    pub(crate) deferred_source_fetches: BTreeMap<String, DeferredSourceFetch>,
    /// Timeline sources whose next fetch must ask for the whole window because
    /// an incremental update named an item the stored window lacks.
    pub(crate) timeline_full_refetch: BTreeSet<String>,
    pub generation: u64,
    pub next_effect_id: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct DeferredSourceFetch {
    pub view_ref: String,
    pub channel: String,
    pub params: serde_json::Value,
}

impl RyeosCore {
    pub fn active_surface(&self) -> Option<&super::presentation_state::SurfaceComposition> {
        self.presentation.as_ref()?.active_surface()
    }
    pub fn active_surface_mut(
        &mut self,
    ) -> Option<&mut super::presentation_state::SurfaceComposition> {
        self.presentation.as_mut()?.active_surface_mut()
    }
    pub fn active_surface_view_sets(&self) -> Option<&[ViewSet]> {
        Some(self.active_surface()?.view_sets())
    }
    pub fn active_view_set(&self) -> Option<&ViewSet> {
        self.presentation.as_ref()?.active_view_set()
    }
    pub fn active_view_set_mut(&mut self) -> Option<&mut ViewSet> {
        self.presentation.as_mut()?.active_view_set_mut()
    }
    pub fn surface_view_sets(
        &self,
    ) -> impl Iterator<Item = (&crate::ids::SurfaceInstanceId, &ViewSet)> {
        self.presentation
            .iter()
            .flat_map(|presentation| presentation.view_sets())
    }
    pub fn view_sets(&self) -> impl Iterator<Item = &ViewSet> {
        self.surface_view_sets().map(|(_, set)| set)
    }
    pub fn view_set(&self, id: crate::ids::ViewSetId) -> Option<&ViewSet> {
        self.view_sets().find(|set| set.id == id)
    }
    pub fn view_set_mut(&mut self, id: crate::ids::ViewSetId) -> Option<&mut ViewSet> {
        let surface = self
            .surface_view_sets()
            .find(|(_, set)| set.id == id)?
            .0
            .clone();
        self.presentation.as_mut()?.view_set_mut(&surface, id)
    }
    pub fn view_set_for_instance(&self, instance: &RyeosViewInstanceKey) -> Option<&ViewSet> {
        Some(
            self.presentation
                .as_ref()?
                .view_set_for_instance(instance)?
                .1,
        )
    }
    pub fn mounted_local_state(&self, instance: &RyeosViewInstanceKey) -> Option<&ViewLocalState> {
        Some(self.presentation.as_ref()?.mount(instance)?.local())
    }
    pub fn mounted_local_state_mut(
        &mut self,
        instance: &RyeosViewInstanceKey,
    ) -> Option<&mut ViewLocalState> {
        if self.move_freeze_restricts_instance(instance) {
            return None;
        }
        self.presentation.as_mut()?.mount_local_mut(instance)
    }
    pub fn input_owner(&self, instance: &RyeosViewInstanceKey) -> Option<RyeosInputOwner> {
        let composition = self.presentation.as_ref()?;
        match composition.mount(instance)? {
            super::presentation_state::MountRef::SurfaceTile {
                surface_id,
                view_set_id,
                ..
            } => Some(RyeosInputOwner::Surface {
                presentation_id: composition.id().clone(),
                surface_instance_id: surface_id.clone(),
                view_set_id,
            }),
            super::presentation_state::MountRef::SurfaceDialog { surface_id, .. } => {
                Some(RyeosInputOwner::SurfaceDialog {
                    presentation_id: composition.id().clone(),
                    surface_instance_id: surface_id.clone(),
                })
            }
            _ => Some(RyeosInputOwner::Shared {
                presentation_id: composition.id().clone(),
            }),
        }
    }
    pub fn mount_owner(
        &self,
        instance: &RyeosViewInstanceKey,
    ) -> Option<crate::ids::UiViewMountOwner> {
        self.presentation.as_ref()?.mount(instance)?;
        instance.mount_owner()
    }
    pub fn mounted_instances(&self) -> impl Iterator<Item = RyeosViewInstanceKey> + '_ {
        self.presentation.iter().flat_map(|presentation| {
            presentation
                .dialogs()
                .values()
                .map(|mount| mount.view().instance_key().clone())
                .chain(
                    presentation.view_sets().flat_map(|(_, set)| {
                        set.tiles.values().map(|tile| tile.instance_key.clone())
                    }),
                )
        })
    }
    pub fn same_surface(
        &self,
        instance: &RyeosViewInstanceKey,
        set_id: crate::ids::ViewSetId,
    ) -> bool {
        let Some(presentation) = self.presentation.as_ref() else {
            return false;
        };
        let Some(crate::ids::UiViewMountOwner::Surface {
            presentation_id,
            surface_instance_id,
        }) = self.mount_owner(instance)
        else {
            return false;
        };
        presentation_id == *presentation.id()
            && presentation
                .view_set(&surface_instance_id, set_id)
                .is_some()
    }

    pub(crate) fn select_surface_instance(
        &mut self,
        id: &crate::ids::SurfaceInstanceId,
        binding: &super::binding::UiBindingAttachmentCoordinate,
    ) -> Vec<RyeosEffect> {
        if !self.composition_write_available() {
            return Vec::new();
        }
        let Some(producer) = self.presentation_operations.producer.as_ref() else {
            return Vec::new();
        };
        let selection = super::seat::UiSurfaceSelection {
            surface_instance_id: id.clone(),
            binding: binding.clone(),
        };
        let payload = serde_json::json!({"key":super::seat::KEY_ACTIVE_SURFACE, "value":selection});
        let Some(root) = self
            .presentation
            .as_ref()
            .and_then(|p| self.binding_attachment(&p.root_binding().binding_attachment_id))
        else {
            return Vec::new();
        };
        if !self.producer_matches_membership(producer)
            || !super::admission_operation::single_seat_append_fits(
                producer,
                "seat.facet",
                &payload,
                root.binding_request_bounds.max_seat_append_bytes,
            )
        {
            return Vec::new();
        }
        if self.presentation_operations.replay_blocked
            || !self
                .presentation
                .as_ref()
                .and_then(|p| p.surfaces().get(id))
                .is_some_and(|surface| surface.binding() == binding)
            || !self
                .binding_attachment(&binding.binding_attachment_id)
                .is_some_and(|attachment| {
                    attachment.binding_generation == binding.binding_generation
                        && attachment.binding_digest == binding.binding_digest
                })
        {
            return Vec::new();
        }
        self.seat.append_facet(
            super::seat::KEY_ACTIVE_SURFACE,
            serde_json::to_value(selection).expect("Surface selection serializes"),
        );
        self.bump_generation();
        Vec::new()
    }

    pub(crate) fn input_key_for(
        &self,
        view_instance_key: RyeosViewInstanceKey,
        view_ref: impl Into<String>,
        input: &super::content::InputBlock,
    ) -> Option<InputBufferKey> {
        let descriptor = self.binding_attachment_for_instance(&view_instance_key)?;
        let key = InputBufferKey::new(view_instance_key, view_ref, input.id.clone(), descriptor);
        let route = self.input_route_for(&key);
        Some(key.scoped_for_input(input, &route))
    }

    pub(crate) fn input_route_for(&self, key: &InputBufferKey) -> super::seat::InputRoute {
        self.route_for_instance(&key.view_instance_key)
    }

    pub(crate) fn route_for_instance(
        &self,
        instance: &RyeosViewInstanceKey,
    ) -> super::seat::InputRoute {
        // Local sequences and canonical chain positions cannot be compared.
        let facet = super::seat::input_route_facet_key(instance);
        let pending = self
            .seat
            .events()
            .get(self.presentation_operations.acknowledged_prefix_len..)
            .unwrap_or_default()
            .iter()
            .rev()
            .find_map(|event| match &event.kind {
                super::seat::SeatEventKind::Facet { key, value } if key == &facet => Some(value),
                _ => None,
            });
        let explicit = pending.map(Some).or_else(|| {
            self.retained_input_routes
                .get(instance)
                .map(|(_, value)| value.as_ref())
        });
        match explicit {
            // Explicit clearing and malformed local intent cannot resurrect
            // an authored invocation target. Replay rejects malformed writes.
            Some(value) => value
                .and_then(|value| serde_json::from_value(value.clone()).ok())
                .unwrap_or_default(),
            None => self
                .binding_context_for_instance(instance)
                .map(|attachment| attachment.initial_input_route.clone())
                .unwrap_or_default(),
        }
    }

    pub(crate) fn route_seq_for_instance(&self, instance: &RyeosViewInstanceKey) -> Option<u64> {
        let prefix = self.presentation_operations.acknowledged_prefix_len;
        let facet = super::seat::input_route_facet_key(instance);
        self.seat
            .events()
            .iter()
            .enumerate()
            .skip(prefix)
            .rev()
            .find_map(|(index, event)| {
                matches!(&event.kind,
                super::seat::SeatEventKind::Facet { key, .. } if key == &facet)
                .then(|| u64::try_from(index + 1).ok())
                .flatten()
            })
            .or_else(|| {
                let (event_seq, _) = self.retained_input_routes.get(instance)?;
                // The replay timestamp identifies its source event in this
                // exact prefix; publish its stable vector ordinal, not the
                // growing prefix length or a cross-domain numeric comparison.
                self.seat
                    .events()
                    .get(..prefix)?
                    .iter()
                    .position(|event| event.seq == *event_seq)
                    .and_then(|index| u64::try_from(index + 1).ok())
            })
    }

    pub(crate) fn set_input_route(
        &mut self,
        key: &InputBufferKey,
        route: &super::seat::InputRoute,
    ) -> Option<u64> {
        if self.route_write_fenced_by_composition(&key.view_instance_key) {
            return None;
        }
        Some(self.seat.append_facet(
            key.route_facet_key(),
            serde_json::to_value(route).expect("InputRoute serializes"),
        ))
    }

    pub(crate) fn input_address_for(&self, key: InputBufferKey) -> Option<RyeosInputAddress> {
        let session = self.data.session.as_ref()?;
        let attachment = self.binding_attachment_for_instance(&key.view_instance_key)?;
        Some(RyeosInputAddress {
            session_id: session.session_id.clone(),
            binding_attachment_id: attachment.binding_attachment_id.clone(),
            binding_generation: attachment.binding_generation,
            binding_digest: attachment.binding_digest.clone(),
            owner: self.input_owner(&key.view_instance_key)?,
            buffer: key,
        })
    }

    pub(crate) fn input_address_is_live(&self, address: &RyeosInputAddress) -> bool {
        let Some(session) = self.data.session.as_ref() else {
            return false;
        };
        if address.session_id != session.session_id
            || self.input_owner(&address.buffer.view_instance_key).as_ref() != Some(&address.owner)
        {
            return false;
        }
        let Some(mount) = self
            .presentation
            .as_ref()
            .and_then(|presentation| presentation.mount(&address.buffer.view_instance_key))
        else {
            return false;
        };
        if !mount.visible()
            || mount.view_ref() != address.buffer.view_ref
            || mount.binding().binding_attachment_id != address.binding_attachment_id
            || mount.binding().binding_generation != address.binding_generation
            || mount.binding().binding_digest != address.binding_digest
        {
            return false;
        }
        let Some(input) = self
            .binding_for_instance(&address.buffer.view_instance_key, &address.buffer.view_ref)
            .and_then(|view| view.input.as_ref())
        else {
            return false;
        };
        self.input_key_for(
            address.buffer.view_instance_key.clone(),
            address.buffer.view_ref.clone(),
            input,
        )
        .as_ref()
            == Some(&address.buffer)
    }

    pub fn new(
        session: BrowserSession,
        presentation_id: &str,
        viewport: BrowserViewport,
        now_ms: u64,
    ) -> Self {
        let mut core = Self::default();
        #[cfg(test)]
        {
            core.data.coverage_wording =
                Some(super::dto::RyeosCoverageWordingDto::unit_test_default());
        }
        core.runtime.viewport = viewport;
        core.runtime.now_ms = now_ms;
        core.runtime.last_tick_ms = now_ms;
        let prepared = (|| -> Result<_, String> {
            if session.ui_binding_contract_revision != crate::UI_BINDING_CONTRACT_REVISION {
                return Err("UI binding contract is not current".into());
            }
            let mut retained = BTreeMap::new();
            for descriptor in &session.binding_attachments {
                let attachment =
                    super::binding_context::RetainedUiBindingAttachment::from_descriptor(
                        descriptor.clone(),
                    )
                    .map_err(|error| error.to_string())?;
                if retained
                    .insert(descriptor.binding_attachment_id.clone(), attachment)
                    .is_some()
                {
                    return Err("duplicate binding attachment identity".into());
                }
            }
            let memberships = session
                .presentations
                .iter()
                .filter(|membership| membership.presentation_id == presentation_id)
                .collect::<Vec<_>>();
            if memberships.len() != 1 {
                return Err("selected presentation membership is absent or duplicated".into());
            }
            let membership = memberships[0];
            let root = retained
                .get(&membership.root_binding.binding_attachment_id)
                .ok_or("presentation root attachment is absent")?;
            let composition = super::presentation_state::PresentationComposition::from_membership(
                membership,
                &root.descriptor,
            )?;
            // Current membership is a dispatch boundary, not a structural
            // replay base. The immutable initialization and causal seat prefix
            // open all Surfaces before adapters enable effects.
            Ok((
                retained,
                composition,
                membership.root_binding.binding_attachment_id.clone(),
            ))
        })();
        core.data.session = Some(session);
        match prepared {
            Ok((retained, composition, root_attachment_id)) => {
                core.binding_attachments = retained;
                core.root_attachment_id = root_attachment_id;
                core.presentation = Some(composition);
            }
            Err(reason) => core.notice(reason, RyeosTone::Danger),
        }
        core
    }

    pub(crate) fn emit(&mut self, kind: RyeosEffectKind) -> RyeosEffect {
        self.next_effect_id += 1;
        self.pending_effects
            .insert(self.next_effect_id, kind.clone());
        RyeosEffect {
            id: self.next_effect_id,
            kind,
        }
    }

    /// Exact prefix accepted by the shared reducer, not merely by an adapter
    /// transport acknowledgement. Native shutdown and later batches must not
    /// advance past a receipt the reducer refused.
    pub fn acknowledged_seat_prefix_len(&self) -> usize {
        self.presentation_operations.acknowledged_prefix_len
    }

    /// Resolve the one retained seat named by this Core's authenticated
    /// session membership. A copied event coordinate cannot select another
    /// presentation or silently use the first of duplicate memberships.
    pub(crate) fn exact_retained_seat_coordinate(&self) -> Result<(String, String), String> {
        let presentation = self.presentation.as_ref().ok_or("presentation absent")?;
        let session = self.data.session.as_ref().ok_or("session absent")?;
        let memberships = session
            .presentations
            .iter()
            .filter(|membership| membership.presentation_id == presentation.id().as_str())
            .collect::<Vec<_>>();
        let [membership] = memberships.as_slice() else {
            return Err("presentation membership is absent or duplicated".into());
        };
        Ok((
            membership.thread_id.clone().ok_or("seat thread absent")?,
            membership
                .chain_root_id
                .clone()
                .ok_or("seat chain root absent")?,
        ))
    }

    pub(crate) fn compiled_binding_operation_for_attachment(
        &self,
        attachment_id: &str,
        coordinate: super::binding::UiBindingCoordinate,
        payload: super::binding::UiBindingPayload,
    ) -> Option<(
        super::binding::UiBindingRequest,
        super::binding::UiBindingRequestBounds,
    )> {
        let attachment = self.binding_attachment(attachment_id)?;
        Some((
            super::binding::UiBindingRequest {
                binding_attachment_id: attachment.binding_attachment_id.clone(),
                binding_generation: attachment.binding_generation,
                binding_digest: attachment.binding_digest.clone(),
                coordinate,
                payload,
            },
            attachment.binding_request_bounds,
        ))
    }

    pub(crate) fn compiled_binding_operation(
        &self,
        instance: &RyeosViewInstanceKey,
        coordinate: super::binding::UiBindingCoordinate,
        payload: super::binding::UiBindingPayload,
    ) -> Option<(
        super::binding::UiBindingRequest,
        super::binding::UiBindingRequestBounds,
    )> {
        // RequiredSubject is an engine execution fence. Keep this check at the
        // common mounted-operation boundary so a new or forged reducer event
        // cannot bypass the more specific source/input/affordance guards.
        if self.instance_has_unresolved_required_subject(instance) {
            return None;
        }
        let retained = self.binding_context_for_instance(instance)?;
        match &coordinate {
            super::binding::UiBindingCoordinate::Source { view_ref, .. }
            | super::binding::UiBindingCoordinate::Affordance { view_ref, .. } => {
                if self.mounted_view_ref(instance) != Some(view_ref.as_str()) {
                    return None;
                }
            }
            super::binding::UiBindingCoordinate::SurfaceRoute => {
                // Shared mount authority never comes from the active Surface.
                retained.descriptor.presentation.definition.surface()?;
            }
        }
        let attachment_id = &retained.descriptor.binding_attachment_id;
        self.compiled_binding_operation_for_attachment(attachment_id, coordinate, payload)
    }

    /// Resolve command grammar from the signed input block currently holding
    /// focus. The reducer never names a view or affordance ID.
    pub(crate) fn focused_command_submit_coordinate(
        &self,
    ) -> Option<super::binding::UiBindingCoordinate> {
        let (instance, view_ref) = self.focused_input_instance()?;
        let affordance_id = self
            .binding_for_instance(&instance.view_instance_key, &view_ref)?
            .input
            .as_ref()?
            .command_submit
            .as_ref()?
            .clone();
        Some(super::binding::UiBindingCoordinate::Affordance {
            view_ref,
            affordance_id,
        })
    }

    /// Resolve thread-control grammar from the exact mounted input origin.
    /// Another view in the same attachment is not authority for this mount.
    pub(crate) fn thread_control_coordinate(&self) -> Option<super::binding::UiBindingCoordinate> {
        let (input, view_ref) = self.focused_input_instance()?;
        let affordance_id = self
            .binding_for_instance(&input.view_instance_key, &view_ref)?
            .input
            .as_ref()?
            .thread_control
            .clone()?;
        Some(super::binding::UiBindingCoordinate::Affordance {
            view_ref,
            affordance_id,
        })
    }

    pub fn has_project_bound(&self) -> bool {
        self.active_surface_attachment()
            .and_then(|attachment| attachment.project_path.as_deref())
            .is_some_and(|path| !path.is_empty())
    }

    pub(crate) fn instance_has_project_bound(&self, instance: &RyeosViewInstanceKey) -> bool {
        self.binding_attachment_for_instance(instance)
            .and_then(|attachment| attachment.project_path.as_deref())
            .is_some_and(|path| !path.is_empty())
    }

    pub fn initial_effects(&mut self) -> Vec<RyeosEffect> {
        self.initial_effects_excluding_subject_refresh(&BTreeSet::new())
    }

    pub(crate) fn initial_effects_excluding_subject_refresh(
        &mut self,
        refreshed_subjects: &BTreeSet<RyeosViewInstanceKey>,
    ) -> Vec<RyeosEffect> {
        if self.data.session.as_ref().is_some_and(|session| {
            !session.session_id.is_empty()
                && session.ui_binding_contract_revision != crate::UI_BINDING_CONTRACT_REVISION
        }) {
            return Vec::new();
        }
        self.normalize_mounted_local_states();
        let visible_input_instances = self.visible_mounted_views();
        let mut effects = Vec::new();
        let roots = self
            .presentation
            .iter()
            .flat_map(|presentation| {
                presentation.ordered_surfaces().map(move |surface| {
                    (
                        presentation.id().clone(),
                        surface.id().clone(),
                        surface.binding().clone(),
                    )
                })
            })
            .collect::<Vec<_>>();
        for (presentation_id, surface_id, coordinate) in roots {
            let Some(attachment) = self
                .binding_attachments
                .get(&coordinate.binding_attachment_id)
            else {
                continue;
            };
            if attachment.descriptor.binding_generation != coordinate.binding_generation
                || attachment.descriptor.binding_digest != coordinate.binding_digest
            {
                continue;
            }
            let surface_ref = attachment.descriptor.root_ref.clone();
            let sources = attachment
                .surface_sources
                .iter()
                .filter(|(_, source)| {
                    source.activation == super::content::SourceActivation::Initial
                        && (!source.requires_project
                            || attachment.descriptor.project_path.is_some())
                })
                .map(|(channel, source)| (channel.clone(), source.clone()))
                .collect::<Vec<_>>();
            for (channel, source) in sources {
                let tile_id = super::source_key::RyeosSurfaceSourceKey {
                    presentation_id: presentation_id.clone(),
                    surface_instance_id: surface_id.clone(),
                    channel: channel.clone(),
                }
                .encode();
                // A surface source that declares `if_revision` as dynamic asks
                // with the held answer's revision, like a view source does.
                let params = self.with_if_revision(&tile_id, &source, source.params.clone());
                if let Some((request, request_bounds)) = self
                    .compiled_binding_operation_for_attachment(
                        &coordinate.binding_attachment_id,
                        super::binding::UiBindingCoordinate::Source {
                            view_ref: surface_ref.clone(),
                            channel: channel.clone(),
                        },
                        super::binding::UiBindingPayload::SourceParameters { params },
                    )
                {
                    effects.push(self.emit(RyeosEffectKind::FetchSource {
                        tile_id,
                        request,
                        request_bounds,
                    }));
                }
            }
        }
        for (instance, view_ref) in &visible_input_instances {
            if !refreshed_subjects.contains(instance) {
                effects.extend(self.emit_fetch_source_for_instance(instance.clone(), view_ref));
            }
        }
        // @-mention sources: fetch the refs each input declares, keyed so the
        // reader (key_context / CompleteInput) reads them back. A generic
        // FetchSource, so clients need no bespoke handling.
        let mention_fetches: Vec<(String, String, String)> = visible_input_instances
            .iter()
            .filter_map(|(instance_key, view_ref)| {
                if self.move_freeze_restricts_instance(instance_key)
                    || self.instance_has_unresolved_required_subject(instance_key)
                {
                    return None;
                }
                let binding = self.binding_for_instance(instance_key, view_ref)?;
                let input = binding.input.as_ref()?;
                input.mentions.as_ref()?;
                Some((
                    super::source_key::RyeosSourceInstanceKey::mention(
                        instance_key.clone(),
                        &input.id,
                    )
                    .encode(),
                    view_ref.clone(),
                    super::binding::input_mentions_channel(&input.id),
                ))
            })
            .collect();
        for (key, view_ref, channel) in mention_fetches {
            let Some(source_instance) = super::source_key::RyeosSourceInstanceKey::decode(&key)
                .map(|key| key.view_instance)
            else {
                continue;
            };
            let Some((request, request_bounds)) = self.compiled_binding_operation(
                &source_instance,
                super::binding::UiBindingCoordinate::Source { view_ref, channel },
                super::binding::UiBindingPayload::SourceParameters {
                    params: serde_json::json!({}),
                },
            ) else {
                continue;
            };
            effects.push(self.emit(RyeosEffectKind::FetchSource {
                tile_id: key,
                request,
                request_bounds,
            }));
        }
        // `completion` sources (the line-start `/` grammar): fetched through the
        // same generic keyed FetchSource as mentions, read back by the
        // slash-completion projectors. No bespoke commands effect.
        let completion_fetches: Vec<(String, String, String)> = visible_input_instances
            .iter()
            .filter_map(|(instance_key, view_ref)| {
                if self.move_freeze_restricts_instance(instance_key)
                    || self.instance_has_unresolved_required_subject(instance_key)
                {
                    return None;
                }
                let binding = self.binding_for_instance(instance_key, view_ref)?;
                let input = binding.input.as_ref()?;
                input.completion.as_ref()?;
                Some((
                    super::source_key::RyeosSourceInstanceKey::completion(
                        instance_key.clone(),
                        &input.id,
                    )
                    .encode(),
                    view_ref.clone(),
                    super::binding::input_completion_channel(&input.id),
                ))
            })
            .collect();
        for (key, view_ref, channel) in completion_fetches {
            let Some(source_instance) = super::source_key::RyeosSourceInstanceKey::decode(&key)
                .map(|key| key.view_instance)
            else {
                continue;
            };
            let Some((request, request_bounds)) = self.compiled_binding_operation(
                &source_instance,
                super::binding::UiBindingCoordinate::Source { view_ref, channel },
                super::binding::UiBindingPayload::SourceParameters {
                    params: serde_json::json!({}),
                },
            ) else {
                continue;
            };
            effects.push(self.emit(RyeosEffectKind::FetchSource {
                tile_id: key,
                request,
                request_bounds,
            }));
        }
        effects
    }

    /// Initialize renderer-local state only from the exact admitted mounted
    /// widget. Shared mounts do not pass through tile construction. Existing
    /// list/field state survives visibility changes and repeated projection.
    pub(crate) fn normalize_mounted_local_states(&mut self) {
        let instances = self
            .mounted_instances()
            .filter_map(|instance| {
                let view = self.mounted_view_ref(&instance)?;
                let binding = self.binding_for_instance(&instance, view)?;
                match binding.widget.as_str() {
                    "field" => Some((instance, ViewLocalState::Field(Default::default()))),
                    "rows" | "table" | "sections" | "timeline" => {
                        let initial = crate::view_set::ViewSpec::bound(view).initial_local_state();
                        Some((instance, initial))
                    }
                    _ => None,
                }
            })
            .collect::<Vec<_>>();
        for (instance, initial) in instances {
            if let Some(local) = self.mounted_local_state_mut(&instance)
                && (matches!(local, ViewLocalState::None)
                    || (matches!(&initial, ViewLocalState::Field(_))
                        && !matches!(local, ViewLocalState::Field(_))))
            {
                *local = initial;
            }
        }
        self.normalize_field_cursor_scopes();
    }

    /// Hint arrival: semantic hook for transient "look" notices. Visual pulse
    /// state is layered on this entry point; refetches are content-bound via
    /// `refresh.on_hint`.
    pub fn note_hint_received(&mut self, kind: &str, payload: &serde_json::Value) {
        let attention_changed = kind == "thread"
            && payload
                .get("event_type")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|event| {
                    matches!(
                        event,
                        "thread_failed" | "thread_killed" | "thread_timed_out"
                    )
                });
        if attention_changed {
            self.runtime.attention_until_ms = self.runtime.now_ms.saturating_add(3_000);
        }
        let patched = kind == "thread" && self.patch_thread_hint(payload);
        if attention_changed || patched {
            self.bump_generation();
        }
    }

    fn patch_thread_hint(&mut self, payload: &serde_json::Value) -> bool {
        let Some(thread_id) = payload.get("thread_id").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let Some(status) = payload.get("status").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let Some(updated_at) = payload
            .get("updated_at")
            .and_then(serde_json::Value::as_str)
        else {
            return false;
        };

        // Resolve only live view instances whose authored source selects a
        // thread collection. Transcript/event sources also contain thread_id,
        // but are not lifecycle rows and must remain byte-for-byte untouched.
        let instances = self.visible_mounted_views();
        let mut targets = Vec::new();
        for (instance_key, view_ref) in instances {
            let Some(binding) = self.binding_for_instance(&instance_key, &view_ref) else {
                continue;
            };
            if binding.widget == "sections" {
                for section in &binding.sections {
                    if is_thread_collection(
                        section
                            .collection
                            .as_ref()
                            .and_then(super::content::CollectionBinding::as_plain),
                    ) {
                        targets.push((
                            super::source_key::RyeosSourceInstanceKey::named(
                                instance_key.clone(),
                                &section.source_channel,
                            )
                            .encode(),
                            section
                                .collection
                                .as_ref()
                                .and_then(super::content::CollectionBinding::as_plain)
                                .unwrap_or_default()
                                .to_owned(),
                        ));
                    }
                }
            } else if let Some((channel, source)) = binding.primary_source()
                && is_thread_collection(
                    source
                        .collection
                        .as_ref()
                        .and_then(super::content::CollectionBinding::as_plain),
                )
            {
                targets.push((
                    super::source_key::RyeosSourceInstanceKey::named(instance_key, channel)
                        .encode(),
                    source
                        .collection
                        .as_ref()
                        .and_then(super::content::CollectionBinding::as_plain)
                        .unwrap_or_default()
                        .to_owned(),
                ));
            }
        }

        let mut changed_sources = Vec::new();
        for (source_key, collection) in targets {
            let Some(source) = self.data.sources.get_mut(&source_key) else {
                continue;
            };
            let old = source.clone();
            if patch_thread_collection(source, &collection, thread_id, status, updated_at) {
                changed_sources.push((source_key, old, source.clone()));
            }
        }
        let mut changed = !changed_sources.is_empty();
        if let Some(threads) = &mut self.data.threads {
            for row in &mut threads.threads {
                changed |= patch_thread_record(row, thread_id, status, updated_at);
            }
        }
        for (source_key, old, new) in changed_sources {
            self.note_source_row_changes(&source_key, Some(&old), &new);
        }
        changed
    }

    pub(crate) fn bump_activity_pulse(&mut self, amount: f32) {
        self.runtime.activity_pulse = (self.runtime.activity_pulse + amount).min(1.0);
    }

    /// Hint arrival: refetch every bound tile or visible slot whose binding
    /// declares `refresh.on_hint: <kind>` or includes it in an array. Content
    /// decides its own liveness.
    pub fn effects_for_hint(&mut self, kind: &str) -> Vec<RyeosEffect> {
        self.effects_for_hints(&[kind.to_string()])
    }

    /// Reconcile one client coalescing window. Targets are unioned across hint
    /// kinds before any effects are emitted, then each source key goes through
    /// the hint single-flight gate. This prevents `[thread, activity]` views
    /// from issuing duplicate reads for one burst.
    pub fn effects_for_hints(&mut self, kinds: &[String]) -> Vec<RyeosEffect> {
        let matching_channels = |binding: &super::content::ViewBinding| {
            binding
                .sources
                .iter()
                .filter(|(_, source)| {
                    // Absent/null inherits the view policy; an explicit empty
                    // object is a declaration of no per-source liveness.
                    let refresh = if source.refresh.is_null() {
                        &binding.refresh
                    } else {
                        &source.refresh
                    };
                    kinds
                        .iter()
                        .any(|kind| refresh_matches_hint(refresh.get("on_hint"), kind))
                })
                .map(|(channel, _)| channel.clone())
                .collect::<Vec<_>>()
        };
        let mut targets = std::collections::BTreeSet::new();
        for (instance_key, view_ref) in self.visible_mounted_views() {
            let Some(binding) = self.binding_for_instance(&instance_key, &view_ref) else {
                continue;
            };
            for channel in matching_channels(binding) {
                targets.insert((instance_key.clone(), view_ref.clone(), channel));
            }
        }
        let mut effects = targets
            .into_iter()
            .flat_map(|(instance_key, view_ref, channel)| {
                self.emit_fetch_source_for_instance_policy(
                    instance_key,
                    &view_ref,
                    true,
                    Some(&channel),
                )
            })
            .collect::<Vec<_>>();
        effects.extend(self.surface_source_hint_effects(kinds));
        effects
    }

    /// Refetch the active Surface's own sources (the ones a Surface declares
    /// for shell chrome, such as the attention counts) whose signed
    /// `refresh.on_hint` names one of `kinds`.
    fn surface_source_hint_effects(&mut self, kinds: &[String]) -> Vec<RyeosEffect> {
        let Some(composition) = self.presentation.as_ref() else {
            return Vec::new();
        };
        let Some(surface) = composition.active_surface() else {
            return Vec::new();
        };
        let presentation_id = composition.id().clone();
        let surface_instance_id = surface.id().clone();
        let coordinate = surface.binding().clone();
        let Some(attachment) = self
            .binding_attachments
            .get(&coordinate.binding_attachment_id)
        else {
            return Vec::new();
        };
        if attachment.descriptor.binding_generation != coordinate.binding_generation
            || attachment.descriptor.binding_digest != coordinate.binding_digest
            || attachment
                .descriptor
                .presentation
                .definition
                .surface()
                .is_none()
        {
            return Vec::new();
        }
        let surface_ref = attachment.descriptor.root_ref.clone();
        let attachment_id = attachment.descriptor.binding_attachment_id.clone();
        let due = attachment
            .surface_sources
            .iter()
            .filter(|(_, source)| {
                source.activation == super::content::SourceActivation::Initial
                    && kinds
                        .iter()
                        .any(|kind| refresh_matches_hint(source.refresh.get("on_hint"), kind))
            })
            .map(|(channel, source)| (channel.clone(), source.clone()))
            .collect::<Vec<_>>();
        due.into_iter()
            .filter_map(|(channel, source)| {
                self.build_fetch_source(
                    &attachment_id,
                    super::source_key::RyeosSurfaceSourceKey {
                        presentation_id: presentation_id.clone(),
                        surface_instance_id: surface_instance_id.clone(),
                        channel: channel.clone(),
                    }
                    .encode(),
                    &surface_ref,
                    &channel,
                    &source,
                    source.params.clone(),
                    false,
                )
            })
            .collect()
    }

    /// Emit the source fetch(es) for a bound view tile, resolving `@facet:`
    /// params against the seat fold (explicit references only). One effect for
    /// a single-source widget; one per section for a `sections` widget.
    pub fn emit_fetch_source(
        &mut self,
        tile_id: crate::ids::TileId,
        view_ref: &str,
    ) -> Vec<RyeosEffect> {
        if self.active_view_set().is_none() {
            return Vec::new();
        }

        let Some(instance_key) = self
            .active_view_set()
            .expect("real Surface tab checked")
            .tiles
            .get(&tile_id)
            .map(|tile| tile.instance_key.clone())
        else {
            return Vec::new();
        };
        self.emit_fetch_source_for_instance(instance_key, view_ref)
    }

    /// Instance-keyed variant: slots and other non-tile hosts subscribe with
    /// stable typed keys. The same instance key addresses the
    /// instance's transient input buffer: a view declaring `input.feeds`
    /// injects its buffer text into the named source param before fetch.
    ///
    /// Every declared named channel is fetched independently. Sections only
    /// reference those channels and never create hidden fetch identities.
    pub fn emit_fetch_source_for_instance(
        &mut self,
        instance_key: RyeosViewInstanceKey,
        view_ref: &str,
    ) -> Vec<RyeosEffect> {
        self.emit_fetch_source_for_instance_policy(instance_key, view_ref, false, None)
    }

    pub(crate) fn refresh_source_channel(
        &mut self,
        instance_key: RyeosViewInstanceKey,
        view_ref: &str,
        channel: &str,
    ) -> Vec<RyeosEffect> {
        let source_key =
            super::source_key::RyeosSourceInstanceKey::named(instance_key.clone(), channel)
                .encode();
        // Fence the old subject even when the newly resolved params are null
        // and therefore emit no replacement fetch.
        self.data
            .source_floor
            .insert(source_key.clone(), self.next_effect_id.saturating_add(1));
        self.data.sources.remove(&source_key);
        self.data.source_errors.remove(&source_key);
        self.data.source_stored_epoch.remove(&source_key);
        self.data.timeline_sources.remove(&source_key);
        self.data.field_sources.remove(&source_key);
        self.data
            .field_projections
            .borrow_mut()
            .remove(&instance_key);
        self.deferred_source_fetches.remove(&source_key);
        self.emit_fetch_source_for_instance_policy(instance_key, view_ref, false, Some(channel))
    }

    fn emit_fetch_source_for_instance_policy(
        &mut self,
        instance_key: RyeosViewInstanceKey,
        view_ref: &str,
        hint_single_flight: bool,
        only_channel: Option<&str>,
    ) -> Vec<RyeosEffect> {
        if self.move_freeze_restricts_instance(&instance_key) {
            return Vec::new();
        }
        if self.instance_has_unresolved_required_subject(&instance_key) {
            return Vec::new();
        }
        let Some(attachment_id) = self
            .binding_attachment_for_instance(&instance_key)
            .map(|descriptor| descriptor.binding_attachment_id.clone())
        else {
            return Vec::new();
        };
        let Some(binding) = self.binding_for_instance(&instance_key, view_ref) else {
            return Vec::new();
        };
        if binding.sources.is_empty() {
            return Vec::new();
        }
        let sources = binding.sources.clone();
        let feeds = binding
            .input
            .as_ref()
            .and_then(|input| input.feeds.as_ref())
            .cloned();
        let input_id = binding.input.as_ref().map(|input| input.id.clone());
        let single_channel = (sources.len() == 1).then_some(());
        let resolved = sources
            .into_iter()
            .filter(|(channel, _)| only_channel.is_none_or(|only| channel == only))
            .filter(|(_, source)| {
                (!source.requires_project || self.instance_has_project_bound(&instance_key))
                    && (only_channel.is_some()
                        || source.activation == super::content::SourceActivation::Initial)
            })
            .filter_map(|(channel, source)| {
                let route = serde_json::to_value(self.route_for_instance(&instance_key))
                    .expect("InputRoute serializes");
                let mut params = super::content::resolve_params(&source.params, |key| {
                    if key == super::seat::KEY_INPUT_ROUTE {
                        Some(route.clone())
                    } else {
                        self.facet_value_for_instance(&instance_key, key)
                    }
                });
                if binding.widget == "field" {
                    params = resolve_field_params(
                        &params,
                        field_local_state_for_instance(self, &instance_key),
                        &channel,
                    );
                }
                // A live-filter buffer belongs to a singular source-backed
                // input. Multi-channel views must express their own explicit
                // field params instead of leaking one buffer across channels.
                if single_channel.is_some()
                    && let (Some(feeds), Some(input_id)) = (&feeds, &input_id)
                {
                    let descriptor = self.binding_attachment_for_instance(&instance_key)?;
                    let key = InputBufferKey::new(
                        instance_key.clone(),
                        view_ref,
                        input_id.clone(),
                        descriptor,
                    );
                    let buffer = self.input_buffers.get(&key.storage_key());
                    let text = buffer.map(|buffer| buffer.text.clone()).unwrap_or_default();
                    let field = buffer.map(|buffer| buffer.filter_field).unwrap_or(0);
                    let param = feeds.active_param(field).to_string();
                    if let Some(object) = params.as_object_mut() {
                        object.insert(param, serde_json::Value::String(text));
                    } else {
                        params = serde_json::json!({ param: text });
                    }
                }
                Some((
                    super::source_key::RyeosSourceInstanceKey::named(
                        instance_key.clone(),
                        &channel,
                    )
                    .encode(),
                    channel,
                    source,
                    params,
                ))
            })
            .collect::<Vec<_>>();
        resolved
            .into_iter()
            .filter_map(|(key, channel, source, params)| {
                self.build_fetch_source(
                    &attachment_id,
                    key,
                    view_ref,
                    &channel,
                    &source,
                    params,
                    hint_single_flight,
                )
            })
            .collect()
    }

    /// Emit one `FetchSource` for a resolved (key, source, params) triple, or
    /// skip when a param references an unset facet (e.g. the inspector's
    /// `@facet:selection.item` before anything is selected): that resolves to
    /// null — nothing to fetch — and dispatching the null arg the op rejects
    /// is a 500, not an empty view.
    /// Raise the acceptance floor to this batch's fetch ids and evict the
    /// keys' stored payloads: the SUBJECT behind these keys changed, so a
    /// response older than this batch must never land under it. Ordinary
    /// refetches skip this — they keep prior data rendering while the
    /// fresh response is in flight.
    pub(crate) fn floor_source_fetches(&mut self, effects: &[RyeosEffect], evict: bool) {
        for effect in effects {
            if let RyeosEffectKind::FetchSource { tile_id, .. } = &effect.kind {
                self.data.source_floor.insert(tile_id.clone(), effect.id);
                if evict {
                    self.data.sources.remove(tile_id);
                    self.data.source_errors.remove(tile_id);
                    self.data.source_stored_epoch.remove(tile_id);
                    self.data.timeline_sources.remove(tile_id);
                    self.data.field_sources.remove(tile_id);
                    if let Some(key) = super::source_key::RyeosSourceInstanceKey::decode(tile_id) {
                        self.data
                            .field_projections
                            .borrow_mut()
                            .remove(&key.view_instance);
                    }
                }
            }
        }
    }

    /// Drop every cached and in-flight source instance owned by one bound
    /// view host. Subject transitions call this before resolving the new
    /// parameters, so an unresolved new subject stays empty and responses for
    /// the prior subject are ignored rather than landing under the new route.
    pub(crate) fn invalidate_view_sources(&mut self, instance_key: &RyeosViewInstanceKey) {
        if let Some(tile) = instance_key.surface_tile_id() {
            let key = tile.0.to_string();
            self.data.tile_files.remove(&key);
        }
        let belongs = |encoded: &str| {
            super::source_key::RyeosSourceInstanceKey::decode(encoded)
                .is_some_and(|key| key.belongs_to(instance_key))
        };
        self.pending_effects.retain(|_, kind| {
            !matches!(kind, RyeosEffectKind::FetchSource { tile_id, .. } if belongs(tile_id))
        });
        self.data.sources.retain(|key, _| !belongs(key));
        self.data.source_errors.retain(|key, _| !belongs(key));
        self.data.source_epoch.retain(|key, _| !belongs(key));
        self.data.source_stored_epoch.retain(|key, _| !belongs(key));
        self.data.source_floor.retain(|key, _| !belongs(key));
        self.data
            .source_subject_fingerprint
            .retain(|key, _| !belongs(key));
        self.data.source_unresolved.retain(|key, _| !belongs(key));
        self.data.timeline_sources.retain(|key, _| !belongs(key));
        self.data.field_sources.retain(|key, _| !belongs(key));
        self.data
            .field_projections
            .borrow_mut()
            .remove(instance_key);
        self.deferred_source_fetches.retain(|key, _| !belongs(key));
    }

    /// A source that declares the `since_chain_seq` parameter and already
    /// holds a window asks only for what changed after that window's highest
    /// seq. The subject fingerprint is taken before this, so the parameter
    /// never reads as a subject change.
    fn with_window_since(
        &mut self,
        source_key: &str,
        source: &super::content::SourceBinding,
        mut params: serde_json::Value,
    ) -> serde_json::Value {
        const SINCE: &str = "since_chain_seq";
        if self.timeline_full_refetch.remove(source_key)
            || !source.dynamic_parameters.iter().any(|name| name == SINCE)
        {
            return params;
        }
        let highest = self
            .data
            .sources
            .get(source_key)
            .and_then(|response| response.get("highest_chain_seq"))
            .and_then(serde_json::Value::as_i64);
        if let (Some(highest), Some(fields)) = (highest, params.as_object_mut()) {
            fields.insert(SINCE.to_string(), highest.to_string().into());
        }
        params
    }

    /// A source that declares the `if_revision` parameter and holds a read
    /// envelope sends that envelope's revision, so an unchanged source answers
    /// `not_modified` and the held rows stay. A source with no held envelope
    /// sends nothing.
    fn with_if_revision(
        &self,
        source_key: &str,
        source: &super::content::SourceBinding,
        mut params: serde_json::Value,
    ) -> serde_json::Value {
        const IF_REVISION: &str = "if_revision";
        if !source
            .dynamic_parameters
            .iter()
            .any(|name| name == IF_REVISION)
        {
            return params;
        }
        // The held answer is of one request; another request (a page turned, a
        // filter changed) holds none, so it asks for a full answer.
        let same_request = self
            .data
            .source_stored_params
            .get(source_key)
            .is_some_and(|held| *held == without_if_revision(&params));
        let revision = self
            .data
            .sources
            .get(source_key)
            .filter(|_| same_request)
            .and_then(super::read_envelope::stored_revision);
        if let (Some(revision), Some(fields)) = (revision, params.as_object_mut()) {
            fields.insert(IF_REVISION.to_string(), revision.into());
        }
        params
    }

    /// Refetch a timeline source's whole window, after an incremental update
    /// that the stored window could not absorb.
    pub(crate) fn refetch_window_in_full(&mut self, source_key: &str) -> Vec<RyeosEffect> {
        let Some(key) = super::source_key::RyeosSourceInstanceKey::decode(source_key) else {
            return Vec::new();
        };
        let super::source_key::RyeosSourceChannel::Named(channel) = &key.channel else {
            return Vec::new();
        };
        let Some(view_ref) = self
            .mounted_view_ref(&key.view_instance)
            .map(str::to_string)
        else {
            return Vec::new();
        };
        self.timeline_full_refetch.insert(source_key.to_string());
        let effects = self.emit_fetch_source_for_instance_policy(
            key.view_instance.clone(),
            &view_ref,
            false,
            Some(channel),
        );
        if effects.is_empty() {
            self.timeline_full_refetch.remove(source_key);
        }
        effects
    }

    fn build_fetch_source(
        &mut self,
        attachment_id: &str,
        source_key: String,
        view_ref: &str,
        channel: &str,
        source: &super::content::SourceBinding,
        params: serde_json::Value,
        hint_single_flight: bool,
    ) -> Option<RyeosEffect> {
        let subject_fingerprint =
            super::field::source_subject_fingerprint(&source.item_ref, &params);
        let prior_subject = self
            .data
            .source_subject_fingerprint
            .insert(source_key.clone(), subject_fingerprint.clone());
        let subject_changed = prior_subject.is_some_and(|prior| prior != subject_fingerprint);
        if subject_changed {
            self.data
                .source_floor
                .insert(source_key.clone(), self.next_effect_id.saturating_add(1));
            self.data.sources.remove(&source_key);
            self.data.source_errors.remove(&source_key);
            self.data.source_stored_epoch.remove(&source_key);
            self.data.timeline_sources.remove(&source_key);
            self.data.field_sources.remove(&source_key);
            if let Some(key) = super::source_key::RyeosSourceInstanceKey::decode(&source_key) {
                self.data
                    .field_projections
                    .borrow_mut()
                    .remove(&key.view_instance);
            }
            self.deferred_source_fetches.remove(&source_key);
        }
        let unresolved = scoped_param_unresolved(&source.params, &params);
        self.data
            .source_unresolved
            .insert(source_key.clone(), unresolved);
        if unresolved {
            return None;
        }
        let params = self.with_window_since(&source_key, source, params);
        let params = self.with_if_revision(&source_key, source, params);
        if hint_single_flight
            && self.pending_effects.values().any(|kind| {
                matches!(kind, RyeosEffectKind::FetchSource { tile_id, .. } if tile_id == &source_key)
            })
        {
            self.deferred_source_fetches.insert(
                source_key,
                DeferredSourceFetch {
                    view_ref: view_ref.to_string(),
                    channel: channel.to_string(),
                    params,
                },
            );
            return None;
        }
        // A fetch that can launch now supersedes any parked request for this
        // key. This is especially important for explicit subject changes
        // (lens/filter/project): an older deferred hint must never refetch the
        // previous subject after the new request settles.
        self.deferred_source_fetches.remove(&source_key);
        self.data.source_errors.remove(&source_key);
        let (request, request_bounds) = self.compiled_binding_operation_for_attachment(
            attachment_id,
            super::binding::UiBindingCoordinate::Source {
                view_ref: view_ref.to_string(),
                channel: channel.to_string(),
            },
            super::binding::UiBindingPayload::SourceParameters { params },
        )?;
        let effect = self.emit(RyeosEffectKind::FetchSource {
            tile_id: source_key.clone(),
            request,
            request_bounds,
        });
        // Mark this as the newest request for the key; an older in-flight fetch
        // for the same key that resolves later is then dropped on arrival.
        self.data.source_epoch.insert(source_key, effect.id);
        Some(effect)
    }

    /// Fetch a presentation-role source for one exact mounted view. Roles are
    /// signed view metadata; this lookup never chooses an executable target.
    pub(crate) fn fetch_view_source_role(
        &mut self,
        instance_key: RyeosViewInstanceKey,
        view_ref: &str,
        role: &str,
        dynamic_params: serde_json::Value,
    ) -> Option<RyeosEffect> {
        if self.instance_has_unresolved_required_subject(&instance_key) {
            return None;
        }
        let attachment_id = self
            .binding_attachment_for_instance(&instance_key)?
            .binding_attachment_id
            .clone();
        let (channel, source) = self
            .binding_for_instance(&instance_key, view_ref)?
            .sources
            .iter()
            .find(|(_, source)| source.role.as_deref() == Some(role))?;
        let channel = channel.clone();
        let source = source.clone();
        let source_key =
            super::source_key::RyeosSourceInstanceKey::named(instance_key.clone(), &channel)
                .encode();
        self.build_fetch_source(
            &attachment_id,
            source_key,
            view_ref,
            &channel,
            &source,
            dynamic_params,
            false,
        )
    }

    pub(crate) fn fetch_surface_source_role(
        &mut self,
        role: &str,
        dynamic_params: serde_json::Value,
    ) -> Option<RyeosEffect> {
        let composition = self.presentation.as_ref()?;
        let surface = composition.active_surface()?;
        let presentation_id = composition.id().clone();
        let surface_instance_id = surface.id().clone();
        let attachment = self
            .binding_attachments
            .get(&surface.binding().binding_attachment_id)?;
        if attachment.descriptor.binding_generation != surface.binding().binding_generation
            || attachment.descriptor.binding_digest != surface.binding().binding_digest
        {
            return None;
        }
        attachment.descriptor.presentation.definition.surface()?;
        let (channel, source) = attachment
            .surface_sources
            .iter()
            .find(|(_, source)| source.role.as_deref() == Some(role))?;
        let channel = channel.clone();
        let source = source.clone();
        let surface_ref = attachment.descriptor.root_ref.clone();
        let attachment_id = attachment.descriptor.binding_attachment_id.clone();
        self.build_fetch_source(
            &attachment_id,
            super::source_key::RyeosSurfaceSourceKey {
                presentation_id,
                surface_instance_id,
                channel: channel.clone(),
            }
            .encode(),
            &surface_ref,
            &channel,
            &source,
            dynamic_params,
            false,
        )
    }

    /// Release one trailing hint reconciliation after the prior request for
    /// the same source key settles. If another (non-hint) request is still in
    /// flight, leave the trailing request parked until the final one settles.
    pub(crate) fn release_deferred_source_fetch(
        &mut self,
        source_key: &str,
    ) -> Option<RyeosEffect> {
        let instance = super::source_key::RyeosSourceInstanceKey::decode(source_key)?.view_instance;
        // Keep the trailing observation parked while its exact source is
        // frozen. Neither its cache/error state nor its request epoch may
        // advance before authoritative transfer reconciliation.
        if self.move_freeze_restricts_instance(&instance) {
            return None;
        }
        if self.pending_effects.values().any(|kind| {
            matches!(kind, RyeosEffectKind::FetchSource { tile_id, .. } if tile_id == source_key)
        }) {
            return None;
        }
        if !self.source_key_is_live(source_key) {
            self.deferred_source_fetches.remove(source_key);
            return None;
        }
        let deferred = self.deferred_source_fetches.remove(source_key)?;
        self.data.source_errors.remove(source_key);
        if self.instance_has_unresolved_required_subject(&instance) {
            return None;
        }
        let (request, request_bounds) = self.compiled_binding_operation(
            &instance,
            super::binding::UiBindingCoordinate::Source {
                view_ref: deferred.view_ref,
                channel: deferred.channel,
            },
            super::binding::UiBindingPayload::SourceParameters {
                params: deferred.params,
            },
        )?;
        let effect = self.emit(RyeosEffectKind::FetchSource {
            tile_id: source_key.to_string(),
            request,
            request_bounds,
        });
        self.data
            .source_epoch
            .insert(source_key.to_string(), effect.id);
        Some(effect)
    }

    fn source_key_is_live(&self, source_key: &str) -> bool {
        super::source_key::RyeosSourceInstanceKey::decode(source_key).is_some_and(|key| {
            self.presentation
                .as_ref()
                .and_then(|presentation| presentation.mount(&key.view_instance))
                .is_some_and(|mount| mount.visible())
        })
    }

    pub fn visible_mounted_views(&self) -> Vec<(RyeosViewInstanceKey, String)> {
        self.mounted_instances()
            .filter_map(|instance| {
                let mount = self.presentation.as_ref()?.mount(&instance)?;
                mount
                    .visible()
                    .then(|| (instance.clone(), mount.view_ref().to_string()))
            })
            .collect()
    }

    /// Does the instance addressed by `instance_id`/`view_ref` declare an
    /// input buffer? (Layout-neutral — slots and tiles answer the same.)
    pub fn instance_declares_input(&self, instance: &RyeosViewInstanceKey, view_ref: &str) -> bool {
        self.binding_for_instance(instance, view_ref)
            .is_some_and(|binding| binding.input.is_some())
    }

    /// Whether the clock moving from `previous_ms` to `now_ms` changes anything
    /// the view reads: a decaying pulse, the attention window, a flash that is
    /// still showing or has just run out, an overlay row whose elapsed label
    /// crosses a boundary, or a new day (the date labels). Read from model
    /// state, never from rendered output.
    pub(crate) fn clock_moves_view(&self, previous_ms: u64, now_ms: u64) -> bool {
        const FLASH_MS: u64 = 2_000;
        const DAY_MS: u64 = 86_400_000;
        let showing = |at_ms: u64| previous_ms.saturating_sub(at_ms) <= FLASH_MS;
        if self.runtime.activity_pulse > 0.0
            || previous_ms < self.runtime.attention_until_ms
            || previous_ms / DAY_MS != now_ms / DAY_MS
        {
            return true;
        }
        let overlay = &self.ui.overlay;
        if overlay.open {
            let before = i64::try_from(previous_ms).unwrap_or(i64::MAX);
            let after = i64::try_from(now_ms).unwrap_or(i64::MAX);
            let label_moves = |row: &super::view_model::RyeosOverlayRowVm| {
                super::view_model::elapsed_label(after.saturating_sub(row.since_ms))
                    != super::view_model::elapsed_label(before.saturating_sub(row.since_ms))
            };
            if overlay
                .needs_you
                .iter()
                .chain(overlay.running.iter())
                .any(label_moves)
            {
                return true;
            }
        }
        if self
            .data
            .timeline_sources
            .values()
            .any(|cache| cache.arrivals.iter().flatten().any(|at| showing(*at)))
        {
            return true;
        }
        self.mounted_instances()
            .any(|instance| match self.mounted_local_state(&instance) {
                Some(ViewLocalState::GenericList { changed_rows, .. }) => {
                    changed_rows.values().any(|flash| showing(flash.at_ms))
                }
                Some(ViewLocalState::Field(field)) => {
                    field.changes.values().any(|change| showing(change.at_ms))
                }
                _ => false,
            })
    }

    /// The next instant at which the clock alone changes something the view
    /// reads, from the core's own clock. A host that wakes then, and for its
    /// own events, misses nothing; there is always a next one, the day
    /// boundary the date labels turn on.
    pub fn next_clock_due_ms(&self) -> u64 {
        const FLASH_MS: u64 = 2_000;
        const DAY_MS: u64 = 86_400_000;
        /// How often something still moving is redrawn.
        const FRAME_MS: u64 = 250;
        let now = self.runtime.now_ms;
        let showing = |at_ms: u64| now.saturating_sub(at_ms) <= FLASH_MS;
        let playing = self
            .field_cursor_scopes
            .values()
            .any(|scope| scope.playback.playing)
            || self.mounted_instances().any(|instance| {
                matches!(
                    self.mounted_local_state(&instance),
                    Some(ViewLocalState::Field(field)) if field.playback.playing
                )
            });
        let flashing = self
            .data
            .timeline_sources
            .values()
            .any(|cache| cache.arrivals.iter().flatten().any(|at| showing(*at)))
            || self
                .mounted_instances()
                .any(|instance| match self.mounted_local_state(&instance) {
                    Some(ViewLocalState::GenericList { changed_rows, .. }) => {
                        changed_rows.values().any(|flash| showing(flash.at_ms))
                    }
                    Some(ViewLocalState::Field(field)) => {
                        field.changes.values().any(|change| showing(change.at_ms))
                    }
                    _ => false,
                });
        if self.runtime.activity_pulse > 0.0 || playing || flashing {
            return now + FRAME_MS;
        }
        let mut due = (now / DAY_MS + 1) * DAY_MS;
        if now < self.runtime.attention_until_ms {
            due = due.min(self.runtime.attention_until_ms);
        }
        let overlay = &self.ui.overlay;
        if overlay.open {
            let clock = i64::try_from(now).unwrap_or(i64::MAX);
            for row in overlay.needs_you.iter().chain(overlay.running.iter()) {
                let change =
                    super::view_model::next_elapsed_change_ms(clock.saturating_sub(row.since_ms));
                due = due.min(now.saturating_add(change));
            }
        }
        due
    }

    pub fn bump_generation(&mut self) {
        self.generation = self.generation.saturating_add(1);
    }

    pub fn notice(&mut self, message: impl Into<String>, tone: RyeosTone) {
        let id = format!("notice:{}", self.generation.saturating_add(1));
        self.ui.notices.push(RyeosNotice {
            id,
            message: message.into(),
            tone,
        });
        const MAX_NOTICES: usize = 8;
        if self.ui.notices.len() > MAX_NOTICES {
            let excess = self.ui.notices.len() - MAX_NOTICES;
            self.ui.notices.drain(0..excess);
        }
        self.bump_generation();
    }

    pub fn notice_replacing_prefix(
        &mut self,
        prefix: &str,
        message: impl Into<String>,
        tone: RyeosTone,
    ) {
        self.ui
            .notices
            .retain(|notice| !notice.message.starts_with(prefix));
        self.notice(message, tone);
    }

    /// Like `notice`, but skips when the most recent notice carries the same
    /// message — for repeatable intents (e.g. Tab on an untargetable route)
    /// that must surface the reason once without spamming it on every press.
    pub fn notice_deduped(&mut self, message: impl Into<String>, tone: RyeosTone) {
        let message = message.into();
        if self
            .ui
            .notices
            .last()
            .is_some_and(|last| last.message == message)
        {
            return;
        }
        self.notice(message, tone);
    }

    /// Why a source response is not a timeline response this client can read:
    /// set only for the primary channel of a mounted timeline view, whose
    /// responses must carry the contract version this client speaks.
    pub(crate) fn timeline_refusal(
        &self,
        source_key: &str,
        response: &serde_json::Value,
    ) -> Option<String> {
        let key = super::source_key::RyeosSourceInstanceKey::decode(source_key)?;
        let view_ref = self.mounted_view_ref(&key.view_instance)?;
        let binding = self.binding_for_instance(&key.view_instance, view_ref)?;
        let primary = binding.widget == "timeline"
            && binding.primary_source().is_some_and(|(channel, _)| {
                key.channel == super::source_key::RyeosSourceChannel::Named(channel.into())
            });
        if !primary {
            return None;
        }
        super::timeline::require_timeline_contract(response).err()
    }

    /// A timeline response this client cannot read: nothing of it is stored,
    /// the window held before is dropped, and the source reads as failed with
    /// the reason, so every renderer shows the refusal in the feed's own place.
    pub(crate) fn refuse_timeline_source(
        &mut self,
        source_key: &str,
        result_id: u64,
        message: String,
    ) {
        self.data.sources.remove(source_key);
        self.data.timeline_sources.remove(source_key);
        self.data
            .source_stored_epoch
            .insert(source_key.to_string(), result_id);
        self.data.source_errors.insert(
            source_key.to_string(),
            super::effect::RyeosUiError::definite("timeline_contract_mismatch", message),
        );
    }

    /// Rebuild the overlay rows from the retained attention response and the
    /// known projects. Open state stays; the selection stays on its index while
    /// that index still names a row, and moves to the last row when the list
    /// shrank under it.
    pub(crate) fn rebuild_overlay_rows(&mut self) {
        use super::dto::RyeosAttentionItemDto;
        use super::event::RyeosUiIntent;
        use super::view_model::{RyeosOverlayActionVm, RyeosOverlayRowVm};
        let projects = self.data.projects.as_ref();
        let where_ = |project_root: Option<&str>| -> String {
            let Some(root) = project_root.filter(|root| !root.is_empty()) else {
                return "this node".to_string();
            };
            projects
                .and_then(|known| known.projects.iter().find(|project| project.root == root))
                .map(|project| project.name.clone())
                .filter(|name| !name.is_empty())
                .or_else(|| {
                    std::path::Path::new(root)
                        .file_name()
                        .map(|tail| tail.to_string_lossy().into_owned())
                })
                .unwrap_or_else(|| "this node".to_string())
        };
        let row = |item: &RyeosAttentionItemDto, running: bool| -> RyeosOverlayRowVm {
            let mut actions = Vec::new();
            if running || item.actions.get("open").copied().unwrap_or(false) {
                actions.push(RyeosOverlayActionVm {
                    keys: "enter".to_string(),
                    word: "open".to_string(),
                    intent: RyeosUiIntent::OpenAttentionItem {
                        chain_root_id: item.subject.chain_root_id.clone(),
                    },
                });
            }
            if !running && item.actions.get("acknowledge").copied().unwrap_or(false) {
                actions.push(RyeosOverlayActionVm {
                    keys: "a".to_string(),
                    word: "acknowledge".to_string(),
                    intent: RyeosUiIntent::AcknowledgeAttentionItem {
                        item_id: item.id.clone(),
                    },
                });
            }
            RyeosOverlayRowVm {
                id: item.id.clone(),
                title: item.title.clone(),
                where_: where_(item.project_root.as_deref()),
                tone: super::view_model::tone_from_name(Some(&item.tone)),
                since_ms: item.since_ms,
                actions,
            }
        };
        let (needs_you, running, needs_you_count, running_count) = match &self.data.attention {
            Some(attention) => (
                attention
                    .items
                    .iter()
                    .map(|item| row(item, false))
                    .collect(),
                attention
                    .running
                    .items
                    .iter()
                    .map(|item| row(item, true))
                    .collect(),
                Some(attention.counts.total),
                Some(attention.running.count),
            ),
            None => (Vec::new(), Vec::new(), None, None),
        };
        let overlay = &mut self.ui.overlay;
        overlay.needs_you = needs_you;
        overlay.running = running;
        overlay.needs_you_count = needs_you_count;
        overlay.running_count = running_count;
        let rows = overlay.row_count();
        overlay.selected = match (overlay.open, overlay.selected, rows) {
            (_, _, 0) => None,
            (true, None, _) => Some(0),
            (_, Some(index), rows) => Some(index.min(rows - 1)),
            (false, None, _) => None,
        };
        self.bump_generation();
    }

    pub(crate) fn rebuild_timeline_source_cache(&mut self, source_key: &str) {
        let previous = self.data.timeline_sources.remove(source_key);
        let Some(instance) = super::source_key::RyeosSourceInstanceKey::decode(source_key)
            .map(|key| key.view_instance)
        else {
            return;
        };
        let Some(view_ref) = self.mounted_view_ref(&instance) else {
            return;
        };
        let Some(binding) = self.binding_for_instance(&instance, view_ref) else {
            return;
        };
        if binding.widget != "timeline" {
            return;
        }
        // Only the timeline's own channel is a folded timeline; other channels
        // (such as the on-demand raw events) are plain responses.
        let is_primary =
            super::source_key::RyeosSourceInstanceKey::decode(source_key).is_some_and(|key| {
                binding.primary_source().is_some_and(|(channel, _)| {
                    key.channel == super::source_key::RyeosSourceChannel::Named(channel.into())
                })
            });
        if !is_primary {
            return;
        }
        let Some(response) = self.data.sources.get(source_key) else {
            return;
        };
        let layout = super::timeline::timeline_layout_for(binding, response, &instance, view_ref);
        let previous_by_key: HashMap<String, (String, Option<u64>)> = previous
            .as_ref()
            .map(|cache| {
                cache
                    .layout
                    .sources
                    .iter()
                    .zip(cache.layout.entries.iter())
                    .zip(cache.arrivals.iter())
                    .filter_map(|((source, entry), arrived)| {
                        Some((
                            source.as_ref()?.key.clone(),
                            (serde_json::to_string(entry).ok()?, *arrived),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let baseline = previous.is_none();
        let arrivals = layout
            .sources
            .iter()
            .zip(layout.entries.iter())
            .map(|(source, entry)| {
                let source = source.as_ref()?;
                if baseline {
                    return None;
                }
                let signature = serde_json::to_string(entry).ok()?;
                match previous_by_key.get(&source.key) {
                    Some((old_signature, arrived)) if old_signature == &signature => {
                        arrived.filter(|at| self.runtime.now_ms.saturating_sub(*at) <= 2_000)
                    }
                    _ => Some(self.runtime.now_ms),
                }
            })
            .collect();
        self.data.timeline_sources.insert(
            source_key.to_string(),
            RyeosTimelineSourceCache { layout, arrivals },
        );
    }

    pub(crate) fn rebuild_field_source_cache(&mut self, source_key: &str) {
        let is_field_instance = super::source_key::RyeosSourceInstanceKey::decode(source_key)
            .is_some_and(|key| {
                matches!(
                    self.mounted_local_state(&key.view_instance),
                    Some(ViewLocalState::Field(_))
                )
            });
        if !is_field_instance {
            self.data.field_sources.remove(source_key);
            return;
        }
        if let Some(key) = super::source_key::RyeosSourceInstanceKey::decode(source_key) {
            self.data
                .field_projections
                .borrow_mut()
                .remove(&key.view_instance);
        }
        let parsed = self
            .data
            .sources
            .get(source_key)
            .map(super::field::parse_field_document);
        match parsed {
            Some(parsed) => {
                self.data
                    .field_sources
                    .insert(source_key.to_string(), parsed);
            }
            None => {
                self.data.field_sources.remove(source_key);
            }
        }
    }

    pub fn envelope(&self, effects: Vec<RyeosEffect>) -> RyeosEnvelope {
        RyeosEnvelope {
            schema_version: "ryeos.ui.envelope.v1".to_string(),
            generation: self.generation,
            view_model: super::view_model::build_view_model(self),
            effects,
        }
    }

    pub fn notices_vm(&self) -> Vec<RyeosNoticeVm> {
        self.ui
            .notices
            .iter()
            .map(|notice| RyeosNoticeVm {
                id: notice.id.clone(),
                message: notice.message.clone(),
                tone: notice.tone,
            })
            .collect()
    }

    /// The currently selected UI target. `None` means the view set's
    /// focused tile remains selected.
    pub(crate) fn open_dialog(&mut self, dialog_id: &str) -> Vec<RyeosEffect> {
        let predecessor = self.focused_view_instance_key();
        let Some((dialog_id, key)) = self
            .presentation
            .as_ref()
            .and_then(|p| p.resolve_dialog(dialog_id, predecessor.as_ref()))
            .map(|(id, dialog)| (id.to_owned(), dialog.view().instance_key().clone()))
        else {
            return Vec::new();
        };
        if self.binding_attachment_for_instance(&key).is_none() {
            return Vec::new();
        }
        let previous_dialog_open = self
            .presentation
            .as_ref()
            .is_some_and(|p| p.dialogs().values().any(|dialog| dialog.is_open()));
        let destination = self.active_surface().and_then(|surface| {
            surface.active_view_set().map(|set| {
                super::presentation_state::PresentationInsertionDestination {
                    surface_instance_id: surface.id().clone(),
                    view_set_id: set.id,
                }
            })
        });
        let context_origin = predecessor.as_ref().and_then(|key| {
            self.presentation
                .as_ref()?
                .dialogs()
                .values()
                .find(|dialog| dialog.view().instance_key() == key)
                .map(|dialog| dialog.context_origin().cloned())
                .unwrap_or_else(|| Some(key.clone()))
        });
        let Some(presentation) = self.presentation.as_mut() else {
            return Vec::new();
        };
        if presentation
            .open_dialog_with_context(&dialog_id, destination, context_origin)
            .is_err()
        {
            return Vec::new();
        }
        if !previous_dialog_open {
            self.dialog_return_focus = predecessor;
        }
        self.focused_input = Some(key);
        self.field_query_editing = None;
        self.bump_generation();
        self.initial_effects()
    }

    pub(crate) fn close_dialog(&mut self, instance_key: &RyeosViewInstanceKey) -> Vec<RyeosEffect> {
        if !self
            .presentation
            .as_mut()
            .is_some_and(|p| p.close_dialog(instance_key))
        {
            return Vec::new();
        }
        if self.focused_input.as_ref() == Some(instance_key) {
            let predecessor = self.dialog_return_focus.take();
            self.focused_input = predecessor.filter(|key| {
                self.presentation
                    .as_ref()
                    .and_then(|p| p.mount(key))
                    .is_some_and(|mount| mount.visible())
            });
        } else {
            self.dialog_return_focus = None;
        }
        if self.field_query_editing.as_ref() == Some(instance_key) {
            self.field_query_editing = None;
        }
        self.launcher_stage = self
            .launcher_stage
            .take()
            .filter(|(instance, _)| instance != instance_key);
        self.bump_generation();
        Vec::new()
    }

    pub fn focus_target(&self) -> Option<RyeosFocusTarget> {
        if let Some(instance) = self.focused_input.as_ref().filter(|instance| {
            self.presentation
                .as_ref()
                .and_then(|presentation| presentation.mount(instance))
                .is_some_and(|mount| mount.visible())
        }) {
            return Some(RyeosFocusTarget::MountedView {
                instance_key: instance.clone(),
            });
        }
        self.focus_target_without_input_focus()
    }

    fn focus_target_without_input_focus(&self) -> Option<RyeosFocusTarget> {
        let set = self.active_view_set()?;
        Some(
            set.focus_target
                .clone()
                .unwrap_or_else(|| RyeosFocusTarget::ViewSetTile {
                    tile_id: set.focused_tile.0.to_string(),
                }),
        )
    }

    pub fn focused_input_instance(&self) -> Option<(InputBufferKey, String)> {
        let instance = self.focused_view_instance_key()?;
        let mount = self.presentation.as_ref()?.mount(&instance)?;
        if !mount.visible() {
            return None;
        }
        let view_ref = mount.view_ref().to_string();
        let input = self
            .binding_for_instance(&instance, &view_ref)?
            .input
            .as_ref()?;
        Some((
            self.input_key_for(instance, view_ref.clone(), input)?,
            view_ref,
        ))
    }

    pub fn focused_input_route(&self) -> super::seat::InputRoute {
        self.focused_input_instance()
            .map(|(key, _)| self.input_route_for(&key))
            .unwrap_or_default()
    }

    pub(crate) fn focused_view_instance_key(&self) -> Option<RyeosViewInstanceKey> {
        self.view_instance_key_for_focus_target(self.focus_target()?)
    }

    pub(crate) fn focused_view_instance_key_without_input_focus(
        &self,
    ) -> Option<RyeosViewInstanceKey> {
        self.view_instance_key_for_focus_target(self.focus_target_without_input_focus()?)
    }

    fn view_instance_key_for_focus_target(
        &self,
        target: RyeosFocusTarget,
    ) -> Option<RyeosViewInstanceKey> {
        match target {
            RyeosFocusTarget::MountedView { instance_key } => Some(instance_key),
            RyeosFocusTarget::ViewSetTile { tile_id } => {
                let tile_id = tile_id.parse::<u64>().ok().map(crate::ids::TileId::new)?;
                Some(
                    self.active_view_set()?
                        .tiles
                        .get(&tile_id)?
                        .instance_key
                        .clone(),
                )
            }
        }
    }

    pub(crate) fn mounted_view_ref(&self, instance: &RyeosViewInstanceKey) -> Option<&str> {
        Some(self.presentation.as_ref()?.mount(instance)?.view_ref())
    }

    pub(crate) fn focus_default_input(&mut self) -> bool {
        let instance = self.default_input_instance();
        self.focused_input = instance;
        self.focused_input.is_some()
    }

    pub fn default_input_instance(&self) -> Option<RyeosViewInstanceKey> {
        self.mounted_instances().find(|instance| {
            self.presentation
                .as_ref()
                .and_then(|presentation| presentation.mount(instance))
                .is_some_and(|mount| mount.visible())
                && self
                    .mounted_view_ref(instance)
                    .is_some_and(|view| self.instance_declares_input(instance, view))
        })
    }

    pub fn has_focused_input(&self) -> bool {
        self.focused_input_instance().is_some()
    }
    pub fn focused_input_buffer(&self) -> Option<&RyeosInputState> {
        let (key, _) = self.focused_input_instance()?;
        self.input_buffers.get(&key.storage_key())
    }
    pub fn focused_input_buffer_mut(&mut self) -> Option<&mut RyeosInputState> {
        let (key, _) = self.focused_input_instance()?;
        if self.move_freeze_restricts_instance(&key.view_instance_key) {
            return None;
        }
        Some(self.input_buffers.entry(key.storage_key()).or_default())
    }

    /// Local drafts use the exact mounted binding's admitted input budget too.
    /// Refuse whole edits: clipping would silently change the operator's text.
    pub(crate) fn admit_focused_input_length(&mut self, bytes: Option<usize>) -> bool {
        let Some((key, _)) = self.focused_input_instance() else {
            return false;
        };
        if self.move_freeze_restricts_instance(&key.view_instance_key) {
            return false;
        }
        let limit = self
            .binding_attachment_for_instance(&key.view_instance_key)
            .map(|attachment| attachment.binding_request_bounds.max_input_bytes);
        if let (Some(bytes), Some(limit)) = (bytes, limit)
            && limit > 0
            && u64::try_from(bytes).is_ok_and(|bytes| bytes <= limit)
        {
            return true;
        }
        self.notice("Input edit exceeds the admitted binding budget or has no valid budget; draft unchanged.", RyeosTone::Warn);
        false
    }

    pub(crate) fn set_focused_input_text_bounded(&mut self, text: String, cursor: usize) -> bool {
        if !self.admit_focused_input_length(Some(text.len())) {
            return false;
        }
        let Some(buffer) = self.focused_input_buffer_mut() else {
            return false;
        };
        buffer.set_text(text, cursor);
        true
    }

    /// Resolve the focused-context capabilities the shared keymap needs.
    /// One base helper so terminal and web build the same context and don't
    /// drift — physical key mapping lives in `ryeos_key_command`, capability
    /// resolution lives here.
    pub fn key_context(&self) -> super::keymap::RyeosKeyContext {
        let focused = self.focused_input_instance();
        let (text, cursor) = focused
            .as_ref()
            .and_then(|(key, _)| self.input_buffers.get(&key.storage_key()))
            .map(|buf| (buf.text.clone(), buf.cursor))
            .unwrap_or_default();
        let input = focused
            .as_ref()
            .and_then(|(key, view_ref)| self.binding_for_instance(&key.view_instance_key, view_ref))
            .and_then(|binding| binding.input.as_ref());

        // Completion can accept now iff the focused input declares the
        // commands completion AND `accept_slash_completion` would produce a
        // result (cursor at end, leading single `/`, a matching record) —
        // the same predicate `CompleteInput` acts on, so Tab never dispatches
        // a no-op completion when it could cycle the target instead.
        let slash_can_accept = focused
            .as_ref()
            .and_then(|(key, view_ref)| {
                let completion = self
                    .binding_for_instance(&key.view_instance_key, view_ref)?
                    .input
                    .as_ref()?
                    .completion
                    .as_ref()?;
                let response = self.data.sources.get(
                    &super::source_key::RyeosSourceInstanceKey::completion(
                        key.view_instance_key.clone(),
                        &key.input_id,
                    )
                    .encode(),
                )?;
                let records = super::content::completion_records(completion, response);
                super::tokenize::accept_slash_completion(records, &text, cursor).map(|_| ())
            })
            .is_some();

        // A mention can accept now iff the cursor sits in an `@`-token and the
        // declared mentions source has a matching ref — the same predicate
        // `CompleteInput` acts on, so Tab completes a mention rather than
        // cycling the target or no-op-ing.
        let mention_can_accept = focused
            .as_ref()
            .and_then(|(key, view_ref)| {
                let mentions = self
                    .binding_for_instance(&key.view_instance_key, view_ref)?
                    .input
                    .as_ref()?
                    .mentions
                    .as_ref()?;
                let (_, partial) = super::tokenize::active_mention(&text, cursor)?;
                let response = self.data.sources.get(
                    &super::source_key::RyeosSourceInstanceKey::mention(
                        key.view_instance_key.clone(),
                        &key.input_id,
                    )
                    .encode(),
                )?;
                let records = super::content::project_mentions(mentions, response);
                (!super::tokenize::mention_completion(&records, partial).is_empty()).then_some(())
            })
            .is_some();
        let input_can_accept_completion = slash_can_accept || mention_can_accept;
        let (focused_row_expandable, focused_row_expanded) =
            self.focused_row_expand_state().unwrap_or((false, false));
        let (focused_tree_collapsible, focused_tree_collapsed) =
            self.focused_tree_row_fold_state().unwrap_or((false, false));
        let timeline_keys = self.focused_timeline_key_state();

        super::keymap::RyeosKeyContext {
            overlay_open: self.ui.overlay.open,
            dialog_open: self.focused_view_instance_key().is_some_and(|key| {
                self.presentation.as_ref().is_some_and(|presentation| {
                    presentation
                        .dialogs()
                        .values()
                        .any(|dialog| dialog.is_open() && dialog.view().instance_key() == &key)
                })
            }),
            launcher_places_open: self.launcher_places_open(),
            rename_open: self.rename_request.is_some(),
            input_visible: focused.is_some() || self.default_input_instance().is_some(),
            input_focused: focused.is_some(),
            input_has_text: !text.is_empty(),
            input_is_live_filter: input.is_some_and(|i| i.is_live_filter()),
            input_filter_fields: input
                .filter(|i| i.is_live_filter())
                .and_then(|i| i.feeds.as_ref())
                .is_some_and(|f| f.field_count() > 1),
            input_has_completion: input
                .is_some_and(|i| i.completion.is_some() || i.mentions.is_some()),
            input_can_accept_completion,
            // Targeting retargets the route, so it's only exposed for a
            // route-submit input (defense-in-depth; content validation also
            // degrades a target on a non-route input).
            input_target_cycle: input
                .filter(|i| i.submits_to_route())
                .and_then(|i| i.target.as_ref())
                .map(|t| t.cycle),
            // The head thread is mid-execution → esc interrupts it.
            head_thread_running: self
                .focused_input_instance()
                .map(|(key, _)| self.input_route_for(&key))
                .unwrap_or_default()
                .thread
                .as_deref()
                .is_some_and(|head| self.head_thread_running(head)),
            focused_row_expandable,
            focused_row_expanded,
            focused_tree_collapsible,
            focused_tree_collapsed,
            focused_timeline_entry: timeline_keys.entry,
            focused_timeline_foldable: timeline_keys.foldable,
            focused_source_failed: timeline_keys.source_failed,
            focused_dock_answer: timeline_keys.dock_answer,
            field: super::keymap::focused_field_key_context(self),
        }
    }

    /// Whether the given thread is still executing per the fetched thread
    /// projections (a non-terminal status). Drives the feed's working
    /// indicator and the esc-interrupt binding.
    pub(crate) fn head_thread_running(&self, head: &str) -> bool {
        self.data.threads.as_ref().is_some_and(|threads| {
            threads.threads.iter().any(|row| {
                row.get("thread_id").and_then(serde_json::Value::as_str) == Some(head)
                    && row
                        .get("status")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|s| {
                            matches!(s, "running" | "created" | "accepted" | "pending")
                        })
            })
        })
    }

    pub(crate) fn note_source_row_changes(
        &mut self,
        source_key: &str,
        old: Option<&serde_json::Value>,
        new: &serde_json::Value,
    ) {
        let Some(instance) = super::source_key::RyeosSourceInstanceKey::decode(source_key)
            .map(|key| key.view_instance)
        else {
            return;
        };
        let Some(view_ref) = self.mounted_view_ref(&instance) else {
            return;
        };
        let Some(binding) = self.binding_for_instance(&instance, view_ref) else {
            return;
        };
        let cursor = match self.mounted_local_state(&instance) {
            Some(ViewLocalState::GenericList { cursor, .. }) => *cursor,
            _ => return,
        };
        let limit = self.data.source_row_limit();
        let total = super::content::source_collection_limited(binding, new, limit)
            .0
            .len();
        let (start, end) = row_signature_window(total, cursor);
        let new_rows = projected_row_signatures(binding, new, start, end, limit);
        if new_rows.is_empty() {
            return;
        }
        let old_rows = old
            .map(|value| projected_row_signatures(binding, value, start, end, limit))
            .unwrap_or_default();
        let now_ms = self.runtime.now_ms;
        let Some(ViewLocalState::GenericList { changed_rows, .. }) =
            self.mounted_local_state_mut(&instance)
        else {
            return;
        };
        let mut live = std::collections::BTreeSet::new();
        let mut changed = false;
        for (key, (signature, tone)) in new_rows {
            live.insert(key.clone());
            let flash = match old_rows.get(&key) {
                Some((old_signature, _)) if *old_signature == signature => continue,
                // A tone transition (created→running, →completed, →failed)
                // flashes in the NEW tone; a same-tone content change
                // flashes generic (None → the renderer's accent). A newly
                // arrived row announces itself in its own tone.
                Some((_, old_tone)) => (*old_tone != tone).then_some(tone).flatten(),
                None => tone,
            };
            changed_rows.insert(
                key,
                crate::view_set::RowFlash {
                    at_ms: now_ms,
                    tone: flash,
                },
            );
            changed = true;
        }
        changed_rows
            .retain(|key, flash| live.contains(key) && now_ms.saturating_sub(flash.at_ms) <= 2_000);
        if changed {
            self.bump_activity_pulse(0.35);
        }
    }

    pub(crate) fn focused_row_expand_state(&self) -> Option<(bool, bool)> {
        self.active_view_set()?;

        let tile_id = self
            .active_view_set()
            .expect("real Surface tab checked")
            .focused_tile;
        let tile = self
            .active_view_set()
            .expect("real Surface tab checked")
            .tiles
            .get(&tile_id)?;
        let binding = self.binding_for_instance(&tile.instance_key, &tile.view.view_ref)?;
        let (key, _, fields) = self.focused_expandable_row(tile_id, binding)?;
        if fields.is_empty() {
            return None;
        }
        let expanded = match &tile.local {
            ViewLocalState::GenericList { expanded_rows, .. } => expanded_rows.contains(&key),
            ViewLocalState::None | ViewLocalState::Field(_) => false,
        };
        Some((true, expanded))
    }

    pub(crate) fn set_focused_row_expanded(&mut self, expand: bool) -> bool {
        if self.active_view_set().is_none() {
            return false;
        }

        let tile_id = self
            .active_view_set()
            .expect("real Surface tab checked")
            .focused_tile;
        let Some(instance) = self
            .active_view_set()
            .expect("real Surface tab checked")
            .tiles
            .get(&tile_id)
            .map(|tile| tile.instance_key.clone())
        else {
            return false;
        };
        self.set_view_row_expanded(&instance, expand)
    }

    pub(crate) fn set_view_row_expanded(
        &mut self,
        instance: &RyeosViewInstanceKey,
        expand: bool,
    ) -> bool {
        if self.active_view_set().is_none() {
            return false;
        }

        let Some(tile_id) = instance.surface_tile_id() else {
            return false;
        };
        let Some(tile) = self
            .active_view_set()
            .expect("real Surface tab checked")
            .tiles
            .get(&tile_id)
        else {
            return false;
        };
        if &tile.instance_key != instance {
            return false;
        }
        let Some(binding) = self.binding_for_instance(&tile.instance_key, &tile.view.view_ref)
        else {
            return false;
        };
        let Some((key, _, fields)) = self.focused_expandable_row(tile_id, binding) else {
            return false;
        };
        if fields.is_empty() {
            return false;
        }
        let Some(tile) = self
            .active_view_set_mut()
            .expect("real Surface tab checked")
            .tiles
            .get_mut(&tile_id)
        else {
            return false;
        };
        let ViewLocalState::GenericList { expanded_rows, .. } = &mut tile.local else {
            return false;
        };
        if expand {
            expanded_rows.insert(key)
        } else {
            expanded_rows.remove(&key)
        }
    }

    pub(crate) fn focused_tree_row_fold_state(&self) -> Option<(bool, bool)> {
        self.active_view_set()?;

        let tile_id = self
            .active_view_set()
            .expect("real Surface tab checked")
            .focused_tile;
        let tile = self
            .active_view_set()
            .expect("real Surface tab checked")
            .tiles
            .get(&tile_id)?;
        let binding = self.binding_for_instance(&tile.instance_key, &tile.view.view_ref)?;
        super::content::table_hierarchy(binding)?;
        let (channel, _) = binding.primary_source()?;
        let source_key =
            super::source_key::RyeosSourceInstanceKey::named(tile.instance_key.clone(), channel)
                .encode();
        let response = self.data.sources.get(&source_key)?;
        let (records, _) = super::content::source_collection_limited(
            binding,
            response,
            self.data.source_row_limit(),
        );
        let (cursor, collapsed_tree_rows) = match &tile.local {
            ViewLocalState::GenericList {
                cursor,
                collapsed_tree_rows,
                ..
            } => (*cursor, collapsed_tree_rows),
            ViewLocalState::None | ViewLocalState::Field(_) => return None,
        };
        let rows = super::content::table_hierarchy_rows(binding, &records, collapsed_tree_rows)?;
        let row = rows.get(cursor.min(rows.len().saturating_sub(1)))?;
        Some((row.has_children, row.collapsed))
    }

    pub(crate) fn set_focused_tree_row_collapsed(&mut self, collapsed: bool) -> bool {
        if self.active_view_set().is_none() {
            return false;
        }

        let tile_id = self
            .active_view_set()
            .expect("real Surface tab checked")
            .focused_tile;
        let Some(tile) = self
            .active_view_set()
            .expect("real Surface tab checked")
            .tiles
            .get(&tile_id)
        else {
            return false;
        };
        let Some(binding) = self.binding_for_instance(&tile.instance_key, &tile.view.view_ref)
        else {
            return false;
        };
        if super::content::table_hierarchy(binding).is_none() {
            return false;
        }
        let Some((key, _)) = self.focused_row_key_and_record(tile_id, binding) else {
            return false;
        };
        let Some(tile) = self
            .active_view_set_mut()
            .expect("real Surface tab checked")
            .tiles
            .get_mut(&tile_id)
        else {
            return false;
        };
        let ViewLocalState::GenericList {
            collapsed_tree_rows,
            ..
        } = &mut tile.local
        else {
            return false;
        };
        if collapsed {
            collapsed_tree_rows.insert(key)
        } else {
            collapsed_tree_rows.remove(&key)
        }
    }

    pub(crate) fn set_view_tree_row_collapsed_key(
        &mut self,
        instance: &RyeosViewInstanceKey,
        key: String,
        collapsed: bool,
    ) -> bool {
        if !self
            .presentation
            .as_ref()
            .and_then(|presentation| presentation.mount(instance))
            .is_some_and(|mount| mount.visible())
        {
            return false;
        }
        let Some(ViewLocalState::GenericList {
            collapsed_tree_rows,
            ..
        }) = self.mounted_local_state_mut(instance)
        else {
            return false;
        };
        if collapsed {
            collapsed_tree_rows.insert(key)
        } else {
            collapsed_tree_rows.remove(&key)
        }
    }

    fn focused_row_key_and_record(
        &self,
        tile_id: crate::ids::TileId,
        binding: &super::content::ViewBinding,
    ) -> Option<(String, serde_json::Value)> {
        self.active_view_set()?;

        let tile = self
            .active_view_set()
            .expect("real Surface tab checked")
            .tiles
            .get(&tile_id)?;
        let cursor = match &tile.local {
            ViewLocalState::GenericList { cursor, .. } => *cursor,
            ViewLocalState::None | ViewLocalState::Field(_) => 0,
        };
        let (channel, _) = binding.primary_source()?;
        let source_key =
            super::source_key::RyeosSourceInstanceKey::named(tile.instance_key.clone(), channel)
                .encode();
        let response = self.data.sources.get(&source_key)?;
        match binding.widget.as_str() {
            "rows" => super::content::source_collection_limited(
                binding,
                response,
                self.data.source_row_limit(),
            )
            .0
            .get(cursor)
            .map(|record| {
                (
                    projected_row_key(record, cursor, &binding.projections),
                    record.clone(),
                )
            }),
            "table" => {
                let (records, _) = super::content::source_collection_limited(
                    binding,
                    response,
                    self.data.source_row_limit(),
                );
                let collapsed_tree_rows = match &tile.local {
                    ViewLocalState::GenericList {
                        collapsed_tree_rows,
                        ..
                    } => collapsed_tree_rows,
                    ViewLocalState::None | ViewLocalState::Field(_) => return None,
                };
                match super::content::table_hierarchy_rows(binding, &records, collapsed_tree_rows) {
                    Some(rows) => {
                        rows.get(cursor.min(rows.len().saturating_sub(1)))
                            .and_then(|row| {
                                records
                                    .get(row.source_index)
                                    .map(|record| (row.key.clone(), record.clone()))
                            })
                    }
                    None => records.get(cursor).map(|record| {
                        (
                            projected_row_key(record, cursor, &binding.projections),
                            record.clone(),
                        )
                    }),
                }
            }
            "timeline" => {
                let built;
                let layout = match self.data.timeline_sources.get(&source_key) {
                    Some(cache) => &cache.layout,
                    None => {
                        built = super::timeline::timeline_layout_for(
                            binding,
                            response,
                            &tile.instance_key,
                            self.mounted_view_ref(&tile.instance_key).unwrap_or(""),
                        );
                        &built
                    }
                };
                let collapsed = match &tile.local {
                    ViewLocalState::GenericList { timeline_folds, .. } => timeline_folds,
                    ViewLocalState::None | ViewLocalState::Field(_) => return None,
                };
                // A one-entry window around the point: the selected entry's
                // detail source, with the live tail entry counted like the
                // rendered view counts it.
                let windowed = super::timeline::fold_timeline_window(
                    layout,
                    super::timeline::live_delta_entry(self),
                    collapsed,
                    cursor,
                    1,
                );
                windowed
                    .folded
                    .sources
                    .get(windowed.selected?)
                    .cloned()
                    .flatten()
                    .map(|source| (source.key, source.raw))
            }
            _ => None,
        }
    }

    fn focused_expandable_row(
        &self,
        tile_id: crate::ids::TileId,
        binding: &super::content::ViewBinding,
    ) -> Option<(String, serde_json::Value, Vec<String>)> {
        self.active_view_set()?;

        if binding.widget != "sections" {
            let (key, record) = self.focused_row_key_and_record(tile_id, binding)?;
            return Some((key, record, super::content::expand_fields(binding)));
        }
        let tile = self
            .active_view_set()
            .expect("real Surface tab checked")
            .tiles
            .get(&tile_id)?;
        let (cursor, collapsed) = match &tile.local {
            ViewLocalState::GenericList {
                cursor, collapsed, ..
            } => (*cursor, collapsed),
            ViewLocalState::None | ViewLocalState::Field(_) => return None,
        };
        let mut flat = 0usize;
        for (section_index, section) in binding.sections.iter().enumerate() {
            if collapsed.contains(&section_index) {
                if cursor == flat {
                    return None;
                }
                flat += 1;
                continue;
            }
            let source_key = super::source_key::RyeosSourceInstanceKey::named(
                tile.instance_key.clone(),
                &section.source_channel,
            )
            .encode();
            let response = self.data.sources.get(&source_key)?;
            let mut records = super::content::source_collection_for_section(section, response);
            records.truncate(self.data.source_row_limit().unwrap_or(usize::MAX));
            if cursor < flat.saturating_add(records.len()) {
                let index = cursor - flat;
                let record = records.get(index)?.clone().into_owned();
                return Some((
                    format!(
                        "{section_index}:{}",
                        projected_row_key(&record, index, &section.projection)
                    ),
                    record,
                    super::content::expand_fields_from_projection(&section.projection),
                ));
            }
            flat += records.len();
        }
        None
    }
}

pub(crate) fn row_key(record: &serde_json::Value, index: usize) -> String {
    for field in ["id", "thread_id", "ref"] {
        if let Some(value) = super::content::field_path(record, field)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
        {
            return format!("{field}:{value}");
        }
    }
    let encoded = serde_json::to_vec(record).unwrap_or_else(|_| index.to_string().into_bytes());
    format!("value:{:x}", Sha256::digest(encoded))
}

/// Resolve a view-authored occurrence identity before using the generic record
/// fallback. Collections such as event streams legitimately contain several
/// records for one thread, so the renderer cannot infer their identity from a
/// convenient shared field such as `thread_id`.
pub(crate) fn projected_row_key(
    record: &serde_json::Value,
    index: usize,
    projection: &serde_json::Value,
) -> String {
    if let Some(path) = projection
        .get("identity")
        .and_then(serde_json::Value::as_str)
        .filter(|path| !path.is_empty())
        && let Some(value) =
            super::content::field_text(record, path).filter(|value| !value.is_empty())
    {
        return format!("identity:{path}:{value}");
    }
    row_key(record, index)
}

/// Per-row `(signature, projected tone)` — the signature detects change,
/// the tone names the transition so the flash can speak it.
fn projected_row_signatures(
    binding: &super::content::ViewBinding,
    response: &serde_json::Value,
    start: usize,
    end: usize,
    limit: Option<usize>,
) -> std::collections::BTreeMap<String, (String, Option<String>)> {
    let (records, _) = super::content::source_collection_limited(binding, response, limit);
    let start = start.min(records.len());
    let end = end.min(records.len()).max(start);
    match binding.widget.as_str() {
        "rows" => records[start..end]
            .iter()
            .enumerate()
            .map(|(offset, raw)| {
                let index = start + offset;
                let record = super::content::project_record_for_binding(binding, raw);
                let signature = serde_json::json!({
                    "primary": record.primary,
                    "meta": record.meta,
                    "tone": record.tone,
                })
                .to_string();
                (
                    projected_row_key(&record.raw, index, &binding.projections),
                    (signature, record.tone.clone()),
                )
            })
            .collect(),
        "table" => {
            let columns = super::content::table_columns(binding);
            records[start..end]
                .iter()
                .enumerate()
                .map(|(offset, raw)| {
                    let index = start + offset;
                    let record = super::content::project_table_record(binding, raw, &columns, 0);
                    let signature = serde_json::json!({
                        "cells": record.cells,
                        "cell_tones": record.cell_tones,
                        "tone": record.tone,
                    })
                    .to_string();
                    (
                        projected_row_key(&record.raw, index, &binding.projections),
                        (signature, record.tone.clone()),
                    )
                })
                .collect()
        }
        _ => std::collections::BTreeMap::new(),
    }
}

fn row_signature_window(total: usize, cursor: usize) -> (usize, usize) {
    const ROW_WINDOW: usize = 96;
    if total <= ROW_WINDOW {
        return (0, total);
    }
    let cursor = cursor.min(total.saturating_sub(1));
    let start = cursor
        .saturating_sub(ROW_WINDOW / 2)
        .min(total.saturating_sub(ROW_WINDOW));
    (start, start + ROW_WINDOW)
}

fn refresh_matches_hint(value: Option<&serde_json::Value>, kind: &str) -> bool {
    match value {
        Some(serde_json::Value::String(s)) => s == kind,
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .any(|item| item.as_str().is_some_and(|s| s == kind)),
        _ => false,
    }
}

/// True when a scoped source reference resolved to null. Traverse the same
/// object/array structure as parameter resolution; no absent subject is fetched.
fn scoped_param_unresolved(original: &serde_json::Value, resolved: &serde_json::Value) -> bool {
    use serde_json::Value;
    match (original, resolved) {
        (Value::Object(orig), res) => orig
            .iter()
            .any(|(k, ov)| scoped_param_unresolved(ov, res.get(k).unwrap_or(&Value::Null))),
        (Value::Array(orig), res) => orig
            .iter()
            .enumerate()
            .any(|(index, ov)| scoped_param_unresolved(ov, res.get(index).unwrap_or(&Value::Null))),
        (Value::String(s), rv) => {
            (s.starts_with("@facet:") || s.starts_with("@field:")) && rv.is_null()
        }
        _ => false,
    }
}

#[cfg(test)]
mod scoped_source_parameter_tests {
    use super::scoped_param_unresolved;
    use serde_json::json;

    #[test]
    fn scoped_references_inside_nested_arrays_remain_unresolved_until_supplied() {
        let authored = json!({"subjects":[{"ids":["literal", "@facet:selection.thread_id"]},
            ["@field:selected.id"]], "optional":null});
        let complete = json!({"subjects":[{"ids":["literal", "T-one"]},
            ["entity:one"]], "optional":null});
        assert!(!scoped_param_unresolved(&authored, &complete));
        for missing in [
            json!({"subjects":[{"ids":["literal",null]},["entity:one"]]}),
            json!({"subjects":[{"ids":["literal","T-one"]},[null]]}),
            json!({"subjects":[{"ids":["literal","T-one"]}]}),
            json!({"subjects":null}),
        ] {
            assert!(scoped_param_unresolved(&authored, &missing));
        }
        assert!(!scoped_param_unresolved(
            &json!([null, "literal"]),
            &json!([null, "literal"])
        ));
    }
}

fn field_local_state_for_instance<'a>(
    core: &'a RyeosCore,
    instance_key: &RyeosViewInstanceKey,
) -> Option<&'a crate::view_set::FieldLocalState> {
    match core.mounted_local_state(instance_key)? {
        ViewLocalState::Field(state) => Some(state),
        _ => None,
    }
}

fn resolve_field_params(
    value: &serde_json::Value,
    state: Option<&crate::view_set::FieldLocalState>,
    source_channel: &str,
) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::String(reference) if reference == "@field:cursor" => state
            .map(|state| serde_json::to_value(&state.cursor).unwrap_or(Value::Null))
            .unwrap_or_else(|| serde_json::json!({ "mode": "live" })),
        Value::String(reference) if reference == "@field:expansions" => Value::Array(
            state
                .into_iter()
                .flat_map(|state| state.expansions.iter())
                .filter_map(|(key, expansion)| {
                    let (source, root_id) = key.split_once('\0')?;
                    if source != source_channel {
                        return None;
                    }
                    Some((root_id, expansion))
                })
                .take(16)
                .map(|(root_id, expansion)| {
                    serde_json::json!({
                        "root_id": root_id,
                        "max_depth": expansion.max_depth,
                        "max_entities": expansion.max_entities,
                        "continuation_token": expansion.continuation_token,
                    })
                })
                .collect(),
        ),
        Value::String(reference) if reference.starts_with("@field:") => Value::Null,
        Value::Array(values) => Value::Array(
            values
                .iter()
                .map(|value| resolve_field_params(value, state, source_channel))
                .collect(),
        ),
        Value::Object(values) => Value::Object(
            values
                .iter()
                .map(|(key, value)| {
                    (
                        key.clone(),
                        resolve_field_params(value, state, source_channel),
                    )
                })
                .collect(),
        ),
        value => value.clone(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rows_wait_for_the_signed_bound_and_a_stated_absence_of_one_is_no_bound() {
        use super::*;
        let mut data = RyeosDataState::default();
        // Nothing loaded: the bound is not known, so no row is drawn.
        assert_eq!(data.source_row_limit(), Some(0));
        let mut wording = crate::ui::dto::RyeosCoverageWordingDto::unit_test_default();
        data.coverage_wording = Some(wording.clone());
        assert_eq!(data.source_row_limit(), Some(500));
        // Loaded wording that states no bound is a source with no bound.
        wording.limits.source_rows = None;
        data.coverage_wording = Some(wording);
        assert_eq!(data.source_row_limit(), None);
    }

    #[test]
    fn shared_widget_local_state_comes_from_exact_authored_binding_and_is_not_reset() {
        use super::*;
        use crate::ui::reducer::test_support;
        let mut session = test_support::session();
        let root = session.root_attachment_id.clone();
        let shared = session
            .binding_attachments
            .iter_mut()
            .find(|binding| binding.binding_attachment_id == root)
            .unwrap();
        shared.presentation.views.insert(
            "view:ryeos/launcher".into(),
            serde_json::json!({"widget":"table"}),
        );
        shared.presentation.views.insert(
            "view:ryeos/input".into(),
            serde_json::json!({"widget":"rows"}),
        );
        let mut core = test_support::core(session);
        core.initial_effects();
        let input = core.presentation.as_ref().unwrap().dialogs()["input"]
            .view()
            .instance_key()
            .clone();
        let dialog = core.presentation.as_ref().unwrap().dialogs()["launcher"]
            .view()
            .instance_key()
            .clone();
        for instance in [&input, &dialog] {
            assert!(matches!(
                core.mounted_local_state(instance),
                Some(ViewLocalState::GenericList { cursor: 0, .. })
            ));
        }
        let ViewLocalState::GenericList {
            cursor,
            collapsed_tree_rows,
            ..
        } = core.mounted_local_state_mut(&dialog).unwrap()
        else {
            panic!("authored table local state");
        };
        *cursor = 3;
        collapsed_tree_rows.insert("retained-row".into());
        let before = core.mounted_local_state(&dialog).unwrap().clone();
        core.open_dialog("launcher");
        core.close_dialog(&dialog);
        core.open_dialog("launcher");
        core.normalize_mounted_local_states();
        assert_eq!(core.mounted_local_state(&dialog), Some(&before));
    }

    use super::*;

    #[test]
    fn unrelated_acknowledged_events_do_not_change_exact_route_token() {
        let mut core =
            crate::ui::reducer::test_support::core(crate::ui::reducer::test_support::session());
        let instance = core.focused_view_instance_key().unwrap();
        let route = serde_json::json!({"thread":"retained-target"});
        let seq = core.seat.append_facet(
            super::super::seat::input_route_facet_key(&instance),
            route.clone(),
        );
        let token = core.route_seq_for_instance(&instance).unwrap();
        core.retained_input_routes
            .insert(instance.clone(), (seq, Some(route)));
        core.presentation_operations.acknowledged_prefix_len = core.seat.events().len();
        assert_eq!(core.route_seq_for_instance(&instance), Some(token));
        core.seat.append_facet("unrelated", serde_json::json!(true));
        core.presentation_operations.acknowledged_prefix_len = core.seat.events().len();
        assert_eq!(core.route_seq_for_instance(&instance), Some(token));
    }

    #[test]
    fn cleared_or_malformed_route_never_resurrects_authored_target() {
        let mut core =
            crate::ui::reducer::test_support::core(crate::ui::reducer::test_support::session());
        let instance = core.focused_view_instance_key().unwrap();
        for binding in core.binding_attachments.values_mut() {
            binding.initial_input_route.thread = Some("authored-target".into());
        }
        assert_eq!(
            core.route_for_instance(&instance).thread.as_deref(),
            Some("authored-target")
        );
        core.retained_input_routes
            .insert(instance.clone(), (999, None));
        assert_eq!(
            core.route_for_instance(&instance),
            super::super::seat::InputRoute::default()
        );
        core.seat.append_facet(
            super::super::seat::input_route_facet_key(&instance),
            serde_json::json!({"thread":"pending-target"}),
        );
        assert_eq!(
            core.route_for_instance(&instance).thread.as_deref(),
            Some("pending-target")
        );
        core.seat.append_facet(
            super::super::seat::input_route_facet_key(&instance),
            serde_json::Value::Null,
        );
        assert_eq!(
            core.route_for_instance(&instance),
            super::super::seat::InputRoute::default()
        );
        core.seat.append_facet(
            super::super::seat::input_route_facet_key(&instance),
            serde_json::json!({"thread":[] }),
        );
        assert_eq!(
            core.route_for_instance(&instance),
            super::super::seat::InputRoute::default()
        );
    }

    #[test]
    fn duplicate_attachment_identity_does_not_choose_first_or_last_authority() {
        let mut session = test_session(serde_json::json!({"name":"test"}));
        let mut conflicting = session.binding_attachments[0].clone();
        conflicting.binding_digest = "different-admission".into();
        conflicting.project_path = Some("/other/project".into());
        conflicting.subject = super::super::binding::UiBindingSubject::UnregisteredProject;
        session.binding_attachments.push(conflicting);
        let mut core = RyeosCore::new(
            session,
            crate::ui::reducer::test_support::FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );
        assert!(core.binding_attachments.is_empty());
        assert!(core.presentation.is_none());
        assert!(core.initial_effects().is_empty());
    }

    #[test]
    fn malformed_additional_attachment_refuses_the_collection() {
        let mut session = test_session(serde_json::json!({"name":"test"}));
        let mut invalid = session.binding_attachments[0].clone();
        invalid.binding_attachment_id = "invalid-additional".into();
        invalid.binding_generation = 0;
        session.binding_attachments.push(invalid);
        let core = RyeosCore::new(
            session,
            crate::ui::reducer::test_support::FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );
        assert!(core.binding_attachments.is_empty());
    }

    #[test]
    fn missing_shared_config_root_cannot_bootstrap_from_remaining_surface() {
        let mut session = crate::ui::reducer::test_support::session();
        let root = session.presentations[0].root_binding.clone();
        let descriptor = session
            .binding_attachments
            .iter()
            .find(|attachment| attachment.binding_attachment_id == root.binding_attachment_id)
            .unwrap();
        assert!(matches!(
            &descriptor.presentation.definition,
            crate::presentation::UiCompositionDefinition::SharedPresentation { .. }
        ));
        session
            .binding_attachments
            .retain(|attachment| attachment.binding_attachment_id != root.binding_attachment_id);
        assert!(
            session
                .binding_attachments
                .iter()
                .any(|attachment| matches!(
                    &attachment.presentation.definition,
                    crate::presentation::UiCompositionDefinition::Surface { .. }
                ))
        );
        let mut candidate = RyeosCore::new(
            session,
            crate::ui::reducer::test_support::FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );
        assert!(candidate.presentation.is_none());
        assert!(candidate.binding_attachments.is_empty());
        assert!(candidate.initial_effects().is_empty());
        assert!(candidate.open_dialog("launcher").is_empty());
        assert!(candidate.notices_vm().iter().any(|notice| {
            notice
                .message
                .contains("presentation root attachment is absent")
        }));
    }

    #[test]
    fn resumed_surface_cold_bootstrap_uses_exact_tab_binding_without_provisional_writes() {
        use crate::ui::binding::{UiSavedSurfaceComposition, UiSavedSurfaceTab};
        use crate::ui::reducer::test_support::{
            claim_fixture_producer, pending_prefix, settle_pending_prefix,
        };
        let mut session = test_session(serde_json::json!({
            "name":"test", "tiles":["view:test/detail"],
            "views":{"view:test/detail":{"widget":"rows"}}
        }));
        let root_id = session.root_attachment_id.clone();
        session.binding_attachments.iter_mut().find(|entry| entry.binding_attachment_id == root_id)
            .unwrap().presentation.views.insert("view:ryeos/launcher".into(), serde_json::from_value(serde_json::json!({
                "widget":"rows", "affordances":[{"id":"resume","presentation_operation":"resume_particular_surface",
                    "invoke":{"plane":"rye","ref":"service:ui/ryeos-ui/surfaces/resume","args":{
                        "id":"{record.id}","expected_revision":"{record.expected_revision}",
                        "view_set_expected_revision":"{record.view_set_expected_revision}","creation_request_id":"{record.creation_request_id}"}}}]
            })).unwrap());
        let mut core = crate::ui::reducer::test_support::core(session);
        let producer = claim_fixture_producer(&mut core);
        settle_pending_prefix(&mut core, &producer);
        core.open_dialog("launcher");
        let instance = core.presentation.as_ref().unwrap().dialogs()["launcher"]
            .view()
            .instance_key()
            .clone();
        core.invoke_affordance(
            &instance,
            "view:ryeos/launcher",
            "resume",
            &serde_json::json!({
                "id":"saved-collection","expected_revision":1,"view_set_expected_revision":1
            }),
        );
        let prepared = pending_prefix(&core)
            .into_iter()
            .find_map(|event| match event.kind {
                crate::ui::seat::SeatEventKind::PresentationOperationPrepared(operation) => {
                    Some(operation)
                }
                _ => None,
            })
            .unwrap();
        let effects = core.acknowledge_seat_prefix(&producer, pending_prefix(&core));
        let invocation = effects
            .iter()
            .find(|effect| {
                matches!(
                    effect.kind,
                    crate::ui::effect::RyeosEffectKind::InvokePresentationOperation { .. }
                )
            })
            .unwrap();
        let origin = core.active_surface_attachment().unwrap().clone();
        let mut membership =
            core.data.session.as_ref().unwrap().presentations[0].surfaces[0].clone();
        membership.surface_instance_id = "55555555-5555-4555-8555-555555555555".into();
        membership.ordinal += 1;
        let mut tab = origin.clone();
        tab.binding_attachment_id = "saved-tab-binding".into();
        let tab_coordinate = crate::ui::binding::UiBindingAttachmentCoordinate {
            binding_attachment_id: tab.binding_attachment_id.clone(),
            binding_generation: tab.binding_generation,
            binding_digest: tab.binding_digest.clone(),
        };
        membership.saved_surface = Some(UiSavedSurfaceComposition {
            provenance:crate::ui::binding::UiSurfaceCompositionProvenance::Library { saved_id:"saved-collection".into(),library_revision:1,record_digest:"a".repeat(64) },
            active_view_set_id:"saved-tab".into(),
            body: crate::ui::binding::UiSavedSurfaceCompositionBody::Particular { tabs:vec![UiSavedSurfaceTab {saved_set_id:"saved-tab".into(),binding:tab_coordinate,
                resolved:serde_json::from_value(serde_json::json!({
                    "id":"saved-tab","name":"Retained tab",
                    "composition":{"schema":2,"id":"saved-tab","title":"Retained tab",
                        "root":{"type":"group","views":["view:test/detail"],"active":0}},
                    "relationships":[{"mount":{"kind":"tile","index":0},"source":{"mode":"follow_own_set"}}],
                    "resolved_selection_work":{"thread":"T-restored","chain_root":"T-root"}
                })).unwrap()
            }] },
        });
        let saved = membership.saved_surface.as_ref().unwrap();
        membership.mount_manifest =
            crate::ui::composition_identity::UiSurfaceMountManifest::allocate(
                core.presentation.as_ref().unwrap().id().clone(),
                crate::ids::SurfaceInstanceId::try_new(membership.surface_instance_id.clone())
                    .unwrap(),
                core.acknowledged_composition_replay()
                    .unwrap()
                    .next_mount_id,
                saved.mount_seeds(),
                Some(&saved.active_view_set_id),
            )
            .unwrap();
        let before = core.presentation.as_ref().unwrap().surfaces().len();
        core.apply_effect_result(crate::ui::effect::RyeosEffectResult {
            id: invocation.id, ok: true, kind: crate::ui::effect::RyeosEffectResultKind::BindingInvoked,
            data: Some(serde_json::json!({"particular_surface":membership.saved_surface,
                "particular_selection":{"kind":"surface","id":"saved-collection","expected_revision":1},
                "ui_transition":{"kind":"resume_particular_surface","presentation_id":producer.presentation_id,
                    "creation_request_id":prepared.operation_id,"surface":membership,"attachment":origin,"tab_attachments":[tab]}})), error: None,
        });
        assert_eq!(core.presentation.as_ref().unwrap().surfaces().len(), before);
        core.acknowledge_seat_prefix(&producer, pending_prefix(&core));
        assert_eq!(
            core.presentation.as_ref().unwrap().surfaces().len(),
            before + 1
        );
        let events = core.seat.events().to_vec();
        assert_eq!(events.len(), core.acknowledged_seat_prefix_len());
        let mut core = RyeosCore::new(
            core.data.session.clone().unwrap(),
            crate::ui::reducer::test_support::FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );
        core.replay_seat_events(events.clone());
        core.require_replayed_initialization().unwrap();
        let set_id = core
            .active_view_set()
            .expect("saved collection is mounted")
            .id;
        assert_eq!(core.active_view_set().unwrap().title, "Retained tab");
        assert_eq!(
            core.insertion_attachment_id(set_id),
            Some("saved-tab-binding")
        );
        assert!(
            core.seat.events() == events.as_slice(),
            "cold bootstrap must retain only the acknowledged history, without provisional writes"
        );
        assert_eq!(
            core.selection_value_in_view_set(set_id, "selection.work"),
            Some(serde_json::json!({"thread":"T-restored","chain_root":"T-root"}))
        );
        let key = crate::ui::seat::selection_storage_key(set_id, "selection.work").unwrap();
        core.seat.append_facet(key.clone(), serde_json::Value::Null);
        assert_eq!(
            core.selection_value_in_view_set(set_id, "selection.work"),
            Some(serde_json::Value::Null)
        );
        core.seat.append_facet(
            key,
            serde_json::json!({"thread":"T-selected","chain_root":"T-other"}),
        );
        assert_eq!(
            core.selection_value_in_view_set(set_id, "selection.work"),
            Some(serde_json::json!({"thread":"T-selected","chain_root":"T-other"}))
        );
    }

    fn test_session(effective_surface: serde_json::Value) -> BrowserSession {
        crate::ui::reducer::test_support::session_with_surface(effective_surface)
    }

    #[test]
    fn authored_projection_identity_distinguishes_occurrences_with_one_subject() {
        let projection = serde_json::json!({ "identity": "event_hash" });
        let first = serde_json::json!({ "thread_id": "T-one", "event_hash": "event-a" });
        let second = serde_json::json!({ "thread_id": "T-one", "event_hash": "event-b" });

        assert_eq!(
            projected_row_key(&first, 0, &projection),
            "identity:event_hash:event-a"
        );
        assert_eq!(
            projected_row_key(&second, 1, &projection),
            "identity:event_hash:event-b"
        );
    }

    #[test]
    fn binding_contract_mismatch_decodes_no_views_and_emits_no_effects() {
        let session = BrowserSession {
            ui_binding_contract_revision: "ryeos.ui.binding.future".to_string(),
            session_id: "session:mismatched".to_string(),
            root_attachment_id: "mismatch".into(),
            binding_attachments: vec![super::super::binding::UiBindingAttachment {
                named_items: Vec::new(),
                binding_attachment_id: "mismatch".into(),
                binding_generation: 1,
                binding_digest: "mismatch".into(),
                root_ref: "surface:test/mismatch".into(),
                root_generation: "mismatch".into(),
                presentation:
                    crate::presentation::UiCompositionPresentation::from_effective_surface(
                        serde_json::json!({
                        "name": "must-not-activate",
                        "tiles": ["view:test/source"],
                        "views": {
                            "view:test/source": {
                                "widget": "list",
                                "sources": {
                                    "default": { "ref": "service:must/not/fetch" }
                                }
                            }
                        }
                        }),
                    )
                    .unwrap(),
                project_path: None,
                subject: super::super::binding::UiBindingSubject::Projectless,
                posture: Default::default(),
                seat_project: crate::ui::seat_project::UiSeatProject::Projectless,
                binding_request_bounds: Default::default(),
            }],
            ..Default::default()
        };

        let mut core = RyeosCore::new(
            session,
            crate::ui::reducer::test_support::FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );
        assert!(core.binding_attachments.is_empty());
        assert!(core.initial_effects().is_empty());
    }

    #[test]
    fn ryeos_input_handles_non_boundary_cursor() {
        let mut input = RyeosInputState {
            text: "é".to_string(),
            cursor: 1,
            ..Default::default()
        };
        input.insert_char('x');
        assert_eq!(input.text, "xé");
        assert_eq!(input.cursor, 1);

        input.set_text("aé".to_string(), 2);
        assert_eq!(input.cursor, 1);
        input.delete_before_cursor();
        assert_eq!(input.text, "é");
        assert_eq!(input.cursor, 0);
    }

    #[test]
    fn sections_view_emits_one_fetch_per_section_under_distinct_keys() {
        let session = test_session(serde_json::json!({
            "name": "t",
            "tiles": ["view:ryeos/ryeos/status"],
            "views": {
                "view:ryeos/ryeos/status": {
                    "widget": "sections",
                    "sources": {
                        "threads": { "ref": "service:threads/list" },
                        "bundles": { "ref": "service:items/list" }
                    },
                    "sections": [
                        { "title": "Threads", "source_channel": "threads", "collection": "rows", "projection": { "primary": "thread_id" } },
                        { "title": "Bundles", "source_channel": "bundles", "collection": "rows", "projection": { "primary": "name" } }
                    ]
                }
            }
        }));
        let mut core = RyeosCore::new(
            session,
            crate::ui::reducer::test_support::FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );
        core = crate::ui::reducer::test_support::core(core.data.session.clone().unwrap());
        let fetches: Vec<(String, String)> = core
            .initial_effects()
            .iter()
            .filter_map(|effect| match &effect.kind {
                RyeosEffectKind::FetchSource {
                    tile_id,
                    request:
                        crate::ui::binding::UiBindingRequest {
                            coordinate:
                                crate::ui::binding::UiBindingCoordinate::Source { channel, .. },
                            ..
                        },
                    ..
                } => Some((tile_id.clone(), channel.clone())),
                _ => None,
            })
            .collect();
        // One fetch per authored channel; channel identity, not declaration
        // iteration order, associates it with its service.
        assert_eq!(fetches.len(), 2, "one fetch per section: {fetches:?}");
        let by_channel = fetches
            .iter()
            .map(|(key, binding_channel)| {
                let decoded = crate::ui::source_key::RyeosSourceInstanceKey::decode(key)
                    .expect("typed source key");
                let crate::ui::source_key::RyeosSourceChannel::Named(channel) = decoded.channel
                else {
                    panic!("view source must use a named channel");
                };
                (channel, binding_channel.clone())
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(
            by_channel.get("threads").map(String::as_str),
            Some("threads")
        );
        assert_eq!(
            by_channel.get("bundles").map(String::as_str),
            Some("bundles")
        );
        assert_ne!(fetches[0].0, fetches[1].0);
    }

    #[test]
    fn bound_view_tiles_emit_generic_source_fetch() {
        let session = test_session(serde_json::json!({
            "name": "t",
            "tiles": ["view:ryeos/threads/list"],
            "views": {
                "view:ryeos/threads/list": {
                    "widget": "rows",
                    "sources": { "default": { "ref": "service:threads/list", "params": { "limit": 5 }, "collection": "rows" } },
                    "projections": { "primary": "item_ref" }
                }
            }
        }));
        let mut core = RyeosCore::new(
            session,
            crate::ui::reducer::test_support::FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );
        core = crate::ui::reducer::test_support::core(core.data.session.clone().unwrap());
        let effects = core.initial_effects();
        let fetch = effects.iter().find_map(|effect| match &effect.kind {
            RyeosEffectKind::FetchSource { request, .. } => match &request.payload {
                crate::ui::binding::UiBindingPayload::SourceParameters { params } => {
                    Some((request.coordinate.clone(), params.clone()))
                }
                _ => None,
            },
            _ => None,
        });
        let (coordinate, params) = fetch.expect("bound tile emits FetchSource");
        assert_eq!(
            coordinate,
            crate::ui::binding::UiBindingCoordinate::Source {
                view_ref: "view:ryeos/threads/list".to_string(),
                channel: "default".to_string(),
            }
        );
        assert_eq!(params["limit"], 5);
    }

    #[test]
    fn a_status_hint_patches_rows_only_in_the_thread_listing_answer() {
        let row =
            || serde_json::json!({"thread_id": "T-1", "status": "running", "updated_at": "1"});
        let mut listing =
            serde_json::json!({"schema": "ryeos.read.threads.list/v1", "rows": [row()]});
        assert!(is_thread_collection(Some("rows")));
        assert!(patch_thread_collection(
            &mut listing,
            "rows",
            "T-1",
            "completed",
            "2"
        ));
        assert_eq!(listing["rows"][0]["status"], "completed");

        let mut other =
            serde_json::json!({"schema": "ryeos.read.records.list/v1", "rows": [row()]});
        assert!(!patch_thread_collection(
            &mut other,
            "rows",
            "T-1",
            "completed",
            "2"
        ));
        assert_eq!(other["rows"][0]["status"], "running");

        let mut tree_read =
            serde_json::json!({"schema": "ryeos.read.threads.tree/v1", "rows": [row()]});
        assert!(patch_thread_collection(
            &mut tree_read,
            "rows",
            "T-1",
            "completed",
            "2"
        ));
        assert_eq!(tree_read["rows"][0]["status"], "completed");

        let mut unnamed = serde_json::json!({"rows": [row()]});
        assert!(!patch_thread_collection(
            &mut unnamed,
            "rows",
            "T-1",
            "completed",
            "2"
        ));

        assert!(!is_thread_collection(Some("threads")));
    }

    #[test]
    fn hint_refetch_matches_string_and_list_forms() {
        let session = test_session(serde_json::json!({
            "name": "t",
            "tiles": ["view:ryeos/threads/list", "view:ryeos/node/status"],
            "views": {
                "view:ryeos/threads/list": {
                    "widget": "rows",
                    "sources": { "default": { "ref": "service:threads/list", "collection": "rows" } },
                    "projections": { "primary": "thread_id" },
                    "refresh": { "on_hint": ["thread", "activity"] }
                },
                "view:ryeos/node/status": {
                    "widget": "text",
                    "sources": { "default": { "ref": "service:node/status" } },
                    "refresh": { "on_hint": "thread" }
                }
            }
        }));
        let mut core = RyeosCore::new(
            session,
            crate::ui::reducer::test_support::FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );

        core = crate::ui::reducer::test_support::core(core.data.session.clone().unwrap());
        let hint_fetches: Vec<String> = core
            .effects_for_hints(&["activity".to_string(), "thread".to_string()])
            .iter()
            .filter_map(|effect| match &effect.kind {
                RyeosEffectKind::FetchSource { request, .. } => match &request.coordinate {
                    crate::ui::binding::UiBindingCoordinate::Source { view_ref, .. } => {
                        Some(view_ref.clone())
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect();
        assert_eq!(
            hint_fetches
                .iter()
                .filter(|view_ref| *view_ref == "view:ryeos/threads/list")
                .count(),
            1,
            "one coalescing window deduplicates views matching multiple hints"
        );
        assert!(hint_fetches.contains(&"view:ryeos/node/status".to_string()));
    }

    #[test]
    fn hint_refetch_preserves_project_requirement_for_visible_sources() {
        let session = test_session(serde_json::json!({
            "name": "t",
            "tiles": ["view:ryeos/project/status"],
            "views": {
                "view:ryeos/project/status": {
                    "widget": "text",
                    "sources": { "default": {
                        "ref": "service:project/status",
                        "requires_project": true,
                        "refresh": { "on_hint": "activity" }
                    }}
                }
            }
        }));
        let mut project_bound = RyeosCore::new(
            session.clone(),
            crate::ui::reducer::test_support::FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );
        project_bound =
            crate::ui::reducer::test_support::core(project_bound.data.session.clone().unwrap());
        assert!(
            project_bound
                .effects_for_hint("activity")
                .iter()
                .any(|effect| matches!(effect.kind, RyeosEffectKind::FetchSource { .. }))
        );

        let mut projectless_session = session;
        projectless_session.binding_attachments[0].project_path = None;
        projectless_session.binding_attachments[0].subject =
            super::super::binding::UiBindingSubject::Projectless;
        let mut projectless = RyeosCore::new(
            projectless_session,
            crate::ui::reducer::test_support::FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );
        projectless =
            crate::ui::reducer::test_support::core(projectless.data.session.clone().unwrap());
        assert!(
            !projectless
                .initial_effects()
                .iter()
                .any(|effect| matches!(effect.kind, RyeosEffectKind::FetchSource { .. }))
        );
        assert!(
            !projectless
                .effects_for_hint("activity")
                .iter()
                .any(|effect| matches!(effect.kind, RyeosEffectKind::FetchSource { .. }))
        );
    }

    #[test]
    fn hint_refetch_reaches_visible_tile_views() {
        let session = crate::ui::reducer::test_support::session_with_surface(serde_json::json!({
            "name": "t",
            "tiles": ["view:ryeos/node/status"],
            "views": {
                "view:ryeos/node/status": {
                    "widget": "text",
                    "sources": { "default": { "ref": "service:node/status" } },
                    "refresh": { "on_hint": "thread" }
                }
            }
        }));
        let mut core = crate::ui::reducer::test_support::core(session);
        let fetches: Vec<(String, crate::ui::binding::UiBindingCoordinate)> = core
            .effects_for_hint("thread")
            .iter()
            .filter_map(|effect| match &effect.kind {
                RyeosEffectKind::FetchSource {
                    tile_id, request, ..
                } => Some((tile_id.clone(), request.coordinate.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(
            fetches,
            vec![(
                crate::ui::source_key::RyeosSourceInstanceKey::named(
                    core.active_view_set()
                        .unwrap()
                        .tiles
                        .values()
                        .next()
                        .unwrap()
                        .instance_key
                        .clone(),
                    "default",
                )
                .encode(),
                crate::ui::binding::UiBindingCoordinate::Source {
                    view_ref: "view:ryeos/node/status".to_string(),
                    channel: "default".to_string(),
                }
            )]
        );
    }

    /// Seed a `view:ryeos/input` binding (chat box: route-fold submit).
    fn with_input_view(core: &mut RyeosCore) {
        *core = crate::ui::reducer::test_support::core(
            crate::ui::reducer::test_support::session_with_surface(
                serde_json::json!({"name":"input-fixture"}),
            ),
        );
        crate::ui::reducer::test_support::fixture_input(core);
        // Test the explicit-focus transition separately from normal boot focus.
        core.focused_input = None;
    }

    #[test]
    fn input_follows_focused_view_instance() {
        let mut core = RyeosCore::default();
        // No input view embedded yet: no instance owns input.
        assert!(!core.has_focused_input());
        with_input_view(&mut core);
        // The open input dialog is available, but does not own input until
        // focus explicitly moves there.
        assert!(!core.has_focused_input());
        let input = core.default_input_instance().unwrap();
        core.dispatch(super::super::event::RyeosEvent::Ui {
            event: super::super::event::RyeosUiEvent::FocusInput,
        });
        let (key, view_ref) = core.focused_input_instance().expect("input focused");
        assert_eq!(view_ref, "view:ryeos/input");
        assert_eq!(key.view_instance_key, input);
        assert_eq!(key.input_id, "line");
        // Closing the dialog removes the instance: focus falls through.
        core.dispatch(super::super::event::RyeosEvent::Ui {
            event: super::super::event::RyeosUiEvent::CloseDialog {
                instance_key: input,
            },
        });
        assert!(!core.has_focused_input());
    }

    #[test]
    fn draft_namespace_requires_the_exact_admitted_binding_coordinate() {
        let session = crate::ui::reducer::test_support::session();
        let descriptor = &session.binding_attachments[0];
        let instance = RyeosViewInstanceKey::shared_dialog(
            &crate::ids::PresentationId::try_new(
                crate::ui::reducer::test_support::FIXTURE_PRESENTATION_ID,
            )
            .unwrap(),
            "input",
        )
        .unwrap();
        let original = InputBufferKey::new(instance.clone(), "view:test/chat", "line", descriptor);
        let mut replaced = descriptor.clone();
        replaced.binding_generation += 1;
        let other = InputBufferKey::new(instance.clone(), "view:test/chat", "line", &replaced);
        assert_ne!(original.storage_key(), other.storage_key());
        let coordinate = super::super::binding::UiBindingAttachmentCoordinate {
            binding_attachment_id: descriptor.binding_attachment_id.clone(),
            binding_generation: descriptor.binding_generation,
            binding_digest: descriptor.binding_digest.clone(),
        };
        assert!(InputBufferKey::storage_key_matches_view_binding(
            &original.storage_key(),
            &instance,
            "view:test/chat",
            &coordinate
        ));
        assert!(!InputBufferKey::storage_key_matches_view_binding(
            &other.storage_key(),
            &instance,
            "view:test/chat",
            &coordinate
        ));
        assert!(!InputBufferKey::storage_key_matches_view_binding(
            &original.storage_key(),
            &instance,
            "view:test/replaced",
            &coordinate
        ));
        assert!(InputBufferKey::storage_key_belongs_to(
            &other.storage_key(),
            &instance
        ));
        let mut predecessor = serde_json::to_value(&original).unwrap();
        predecessor.as_object_mut().unwrap().remove("binding_scope");
        assert!(serde_json::from_value::<InputBufferKey>(predecessor).is_err());
    }

    #[test]
    fn conversation_drafts_follow_chain_roots_without_crossing_targets() {
        let session = crate::ui::reducer::test_support::session();
        let descriptor = &session.binding_attachments[0];
        let input: super::super::content::InputBlock = serde_json::from_value(serde_json::json!({
            "id": "line",
            "submit": "route"
        }))
        .unwrap();
        let base = || {
            InputBufferKey::new(
                RyeosViewInstanceKey::shared_dialog(
                    &crate::ids::PresentationId::try_new(
                        crate::ui::reducer::test_support::FIXTURE_PRESENTATION_ID,
                    )
                    .unwrap(),
                    "input",
                )
                .unwrap(),
                "view:ryeos/input",
                "line",
                descriptor,
            )
        };
        let first_head = super::super::seat::InputRoute {
            thread: Some("T-head-1".to_string()),
            chain_root: Some("T-root-1".to_string()),
            ..Default::default()
        };
        let next_head = super::super::seat::InputRoute {
            thread: Some("T-head-2".to_string()),
            chain_root: Some("T-root-1".to_string()),
            ..Default::default()
        };
        let other_work = super::super::seat::InputRoute {
            thread: Some("T-head-3".to_string()),
            chain_root: Some("T-root-2".to_string()),
            ..Default::default()
        };

        let first = base().scoped_for_input(&input, &first_head).storage_key();
        let continued = base().scoped_for_input(&input, &next_head).storage_key();
        let other = base().scoped_for_input(&input, &other_work).storage_key();
        assert_eq!(first, continued, "a head ratchet retains the work draft");
        assert_ne!(first, other, "another chain cannot inherit that draft");
    }

    #[test]
    fn daemon_session_with_invalid_surface_does_not_gain_preview_content() {
        let session = BrowserSession {
            session_id: "ui-session-1".to_string(),
            ui_binding_contract_revision: crate::UI_BINDING_CONTRACT_REVISION.to_string(),
            root_attachment_id: "broken".into(),
            binding_attachments: vec![super::super::binding::UiBindingAttachment {
                named_items: Vec::new(),
                binding_attachment_id: "broken".into(),
                binding_generation: 1,
                binding_digest: "broken".into(),
                root_ref: "config:test/broken".into(),
                root_generation: "broken".into(),
                presentation:
                    crate::presentation::UiCompositionPresentation::from_effective_surface(
                        serde_json::json!({
                            "name": "broken"
                        }),
                    )
                    .unwrap(),
                project_path: None,
                subject: super::super::binding::UiBindingSubject::Projectless,
                posture: Default::default(),
                seat_project: crate::ui::seat_project::UiSeatProject::Projectless,
                binding_request_bounds: super::super::binding::UiBindingRequestBounds {
                    max_request_bytes: 4096,
                    max_input_bytes: 1024,
                    max_seat_append_bytes: 64 * 1024,
                },
            }],
            ..Default::default()
        };
        let core = RyeosCore::new(
            session,
            crate::ui::reducer::test_support::FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );

        assert!(core.binding_attachments.is_empty());
        assert!(core.presentation.is_none());
        assert!(!core.ui.notices.is_empty());
    }

    #[test]
    fn ryeos_core_exposes_the_open_input_dialog_as_default_input() {
        let mut core = RyeosCore::default();
        with_input_view(&mut core);
        let vm = super::super::view_model::build_view_model(&core);
        assert!(crate::ui::reducer::test_support::fixture_input_vm(&vm).is_some());
        assert!(core.default_input_instance().is_some());
    }

    #[test]
    fn hidden_input_ignores_stale_input_events() {
        let mut core = RyeosCore::default();
        with_input_view(&mut core);
        core.dispatch(super::super::event::RyeosEvent::Ui {
            event: super::super::event::RyeosUiEvent::FocusInput,
        });
        let (key, _) = core.focused_input_instance().unwrap();
        let stale_address = core.input_address_for(key).unwrap();
        let input = core.default_input_instance().unwrap();
        core.dispatch(super::super::event::RyeosEvent::Ui {
            event: super::super::event::RyeosUiEvent::CloseDialog {
                instance_key: input,
            },
        });

        let effects = core.dispatch(super::super::event::RyeosEvent::Ui {
            event: super::super::event::RyeosUiEvent::InsertInputChar { ch: 'x' },
        });
        assert!(effects.is_empty());
        assert!(core.focused_input_buffer().is_none());

        let effects = core.dispatch(super::super::event::RyeosEvent::Ui {
            event: super::super::event::RyeosUiEvent::InputAt {
                address: stale_address,
                action: super::super::event::RyeosInputAction::SetText {
                    text: "must not become another mount's draft".into(),
                    cursor: 0,
                },
            },
        });
        assert!(effects.is_empty());
        assert!(
            core.input_buffers
                .values()
                .all(|input| input.text.is_empty())
        );

        // No focused input instance: submit is a no-op.
        let effects = core.dispatch(super::super::event::RyeosEvent::Ui {
            event: super::super::event::RyeosUiEvent::SubmitInput,
        });
        assert!(effects.is_empty());
        assert!(core.ui.notices.is_empty());
    }

    #[test]
    fn visible_input_without_a_route_refuses_before_dispatch_and_preserves_draft() {
        let mut core = RyeosCore::default();
        with_input_view(&mut core);
        // A shared input owns its own route; it must not borrow the active
        // Surface's target. No executable binding is reached without a route.
        core.dispatch(super::super::event::RyeosEvent::Ui {
            event: super::super::event::RyeosUiEvent::FocusInput,
        });
        core.focused_input_buffer_mut()
            .unwrap()
            .set_text("run this".to_string(), 8);
        let effects = core.dispatch(super::super::event::RyeosEvent::Ui {
            event: super::super::event::RyeosUiEvent::SubmitInput,
        });
        assert!(effects.is_empty());
        assert_eq!(core.ui.notices.len(), 1);
        assert_eq!(
            core.ui.notices[0].message,
            "Input has no target — the surface declares no route."
        );
        assert_eq!(core.focused_input_buffer().unwrap().text, "run this");
    }
}
