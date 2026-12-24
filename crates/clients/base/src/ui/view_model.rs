use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::content::ViewBinding;
use super::event::RyeosUiIntent;
use super::event::{RyeosTransportChannel, RyeosTransportFreshness};
use super::model::RyeosCore;
use super::seat::InvokeTemplate;
use crate::ids::{RyeosViewInstanceKey, TileId};
use crate::layout::{LayoutTree, SplitAxis};
use crate::view_set::{TileState, ViewLocalState};

mod dialogs;
mod execution;
mod session;
pub use super::timeline::{RyeosTimelineDockActionVm, RyeosTimelineDockVm, RyeosTimelineLaneVm};
pub use dialogs::{RyeosCommandChoice, RyeosDialogVm, RyeosShortcutEntryVm, RyeosTileIntentVm};
pub use execution::RyeosTimelineEntryVm;
use execution::{facet_backed_response, focused_timeline_entry, retry_intent_for_focused_row};
pub use session::{
    RyeosChipMarkVm, RyeosProjectChipVm, RyeosSessionVm, RyeosSurfaceChipVm, RyeosSurfaceChoiceVm,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosViewModel {
    pub schema_version: String,
    pub generation: u64,
    #[serde(default)]
    pub now_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_chain_root_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_url: Option<String>,
    pub session: RyeosSessionVm,
    pub chrome: RyeosChromeVm,
    pub presentation: RyeosPresentationVm,
    pub view_set: Option<RyeosViewSetVm>,
    pub dialogs: Vec<RyeosDialogVm>,
    pub notices: Vec<RyeosNoticeVm>,
    pub transport: RyeosTransportVm,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effect_failures: Vec<RyeosEffectFailureVm>,
    /// The attention overlay: what needs the user and what is running.
    #[serde(default)]
    pub overlay: RyeosOverlayVm,
    /// A rename a command asked for and no client has taken yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rename: Option<RyeosRenameVm>,
}

/// A requested rename: what it names and the name it starts from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosRenameVm {
    pub target: super::event::RyeosRenameTarget,
    pub title: String,
}

/// The attention overlay lists: rows that need the user and rows that are
/// running, each list with the full count when the rows shown are a subset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RyeosOverlayVm {
    /// Whether the overlay sheet is open.
    pub open: bool,
    /// The selected row as a flat index across `needs_you` then `running`.
    pub selected: Option<usize>,
    pub needs_you: Vec<RyeosOverlayRowVm>,
    pub running: Vec<RyeosOverlayRowVm>,
    pub needs_you_count: Option<usize>,
    pub running_count: Option<usize>,
    /// Key hints for the sheet footer: move, open, acknowledge, close.
    pub key_hints: Vec<RyeosKeyHintVm>,
}

/// How long since, in the largest whole unit: `now`, `5m`, `2h`, `3d`. The
/// one place a clock reading becomes this label, so the core can tell when a
/// tick changes what a client shows.
pub fn elapsed_label(ms: i64) -> String {
    let seconds = ms.max(0) / 1000;
    match seconds {
        0..60 => "now".to_owned(),
        60..3600 => format!("{}m", seconds / 60),
        3600..86400 => format!("{}h", seconds / 3600),
        _ => format!("{}d", seconds / 86400),
    }
}

/// How long from `ms` elapsed until [`elapsed_label`] next reads differently.
pub(crate) fn next_elapsed_change_ms(ms: i64) -> u64 {
    let ms = u64::try_from(ms.max(0)).unwrap_or(0);
    let unit: u64 = match ms / 1000 {
        0..3600 => 60_000,
        3600..86400 => 3_600_000,
        _ => 86_400_000,
    };
    (ms / unit + 1) * unit - ms
}

impl RyeosOverlayVm {
    /// The number of rows the selection ranges over.
    pub fn row_count(&self) -> usize {
        self.needs_you.len() + self.running.len()
    }

    /// The row at a flat index: `needs_you` first, then `running`.
    pub fn row(&self, index: usize) -> Option<&RyeosOverlayRowVm> {
        self.needs_you
            .get(index)
            .or_else(|| self.running.get(index.checked_sub(self.needs_you.len())?))
    }
}

/// One overlay row: what it is, where it lives, how urgent, how long it has
/// been waiting, and the actions offered on it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosOverlayRowVm {
    pub id: String,
    pub title: String,
    #[serde(rename = "where")]
    pub where_: String,
    pub tone: RyeosTone,
    pub since_ms: i64,
    pub actions: Vec<RyeosOverlayActionVm>,
}

/// One action on an overlay row: the key to show, its word, and the intent
/// the action dispatches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosOverlayActionVm {
    pub keys: String,
    pub word: String,
    pub intent: RyeosUiIntent,
}

/// Which edge of the shell a bar sits on, or that it is hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RyeosEdgeVm {
    #[default]
    Left,
    Top,
    Right,
    Bottom,
    Hidden,
}

/// Where the Surface switcher is placed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RyeosSwitcherVm {
    pub edge: RyeosEdgeVm,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosTransportVm {
    pub freshness: RyeosTransportFreshness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_at_ms: Option<u64>,
    pub channels: Vec<RyeosTransportChannelVm>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosTransportChannelVm {
    pub channel: RyeosTransportChannel,
    pub freshness: RyeosTransportFreshness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<super::effect::RyeosUiError>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosEffectFailureVm {
    pub effect_id: u64,
    pub error: super::effect::RyeosUiError,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosChromeVm {
    pub title: String,
    pub subtitle: String,
    pub health_label: String,
    pub health_tone: RyeosTone,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosPresentationVm {
    pub schema_version: String,
    pub theme: RyeosThemeVm,
    pub chrome: RyeosPresentationChromeVm,
    pub metrics: RyeosPresentationMetricsVm,
    pub frame: RyeosFrameVm,
    pub motion: Vec<RyeosMotionEventVm>,
}

/// Shared semantic presentation signals.
///
/// Rust owns RyeOS meaning: counts, modes, health, focus, and semantic motion.
/// Renderers own pixels, easing, glyph choice, DOM/canvas/TUI implementation,
/// and how these signals are mapped into local visual affordances.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosPresentationMetricsVm {
    pub tile_count: usize,
    pub thread_count: usize,
    pub project_count: usize,
    pub service_count: usize,
    pub schedule_count: usize,
    pub active_thread_count: i64,
    pub activity_level: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosThemeVm {
    /// The stored preference: `system` or an installed theme's ref.
    pub id: String,
    pub tone: RyeosTone,
    /// The installed themes, when the daemon has delivered them. A renderer
    /// resolves `id` against this (`system` follows the platform) and keeps
    /// its boot palette until it arrives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalogue: Option<crate::theme_preference::ThemeCatalogue>,
    /// The ground of the active Surface in each theme that has one, by theme
    /// ref. A renderer draws the entry of the theme it resolved.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grounds: BTreeMap<String, RyeosGroundVm>,
}

/// The picture drawn behind the active Surface's panels. `picture` is a hash
/// the daemon granted this session; `picture_state` is `unavailable` when the
/// ground's binding failed, and the Surface is then drawn flat. `origin` says
/// which precedence tier supplied it, so a renderer can draw a theme's
/// picture quieter than one the subject claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RyeosGroundVm {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<crate::art::ArtRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture_state: Option<String>,
    pub origin: String,
}

/// The precedence tier a theme's Surface ground comes from. The tiers above
/// it (the principal's choice, the node operator's overlay, the Surface's own
/// binding) are consulted before it when they exist; none exists yet.
pub const GROUND_ORIGIN_THEME: &str = "theme";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosPresentationChromeVm {
    pub title: String,
    pub version_label: String,
    /// Surface-declared border treatment for tiles and
    /// panels: thick | thin | hidden | none. Renderers map the name to
    /// local glyphs/pixels — content declares, renderers map.
    pub border: String,
    pub top_bar: RyeosTopBarVm,
    pub status_bar: RyeosStatusBarVm,
    #[serde(default)]
    pub switcher: RyeosSwitcherVm,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosTopBarVm {
    pub visible: bool,
    pub tabs: Vec<RyeosViewSetTabVm>,
    /// Whether the add-tab affordance is offered; the active Surface's
    /// `style.add_tab`, true unless it declares false.
    pub add_tab: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosViewSetTabVm {
    pub view_set_id: crate::ids::ViewSetId,
    pub number: usize,
    pub title: String,
    pub active: bool,
    pub tile_count: usize,
    /// Whether any of this view set's work needs the user; None when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_you: Option<bool>,
    /// Whether any of this view set's work is running; None when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosStatusBarVm {
    pub visible: bool,
    pub segments: Vec<RyeosStatusSegmentVm>,
    /// Key hints for the focused context, in priority order, at most 7.
    pub key_hints: Vec<RyeosKeyHintVm>,
    #[serde(default)]
    pub edge: RyeosEdgeVm,
    /// Whether this is the user's first run (a fixture-set signal for now).
    #[serde(default)]
    pub first_run: bool,
    #[serde(default)]
    pub energy: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attention: Option<RyeosTone>,
}

impl RyeosStatusBarVm {
    /// The hints as one line of text: `keys word` pieces joined by ` · `.
    pub fn key_hint_text(&self) -> String {
        self.key_hints
            .iter()
            .map(|hint| format!("{} {}", hint.keys, hint.word).trim().to_string())
            .collect::<Vec<_>>()
            .join(" · ")
    }
}

/// One key hint: the keys in the shell's display notation and the word that
/// says what they do.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosKeyHintVm {
    pub keys: String,
    pub word: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosStatusSegmentVm {
    pub id: String,
    pub label: Option<String>,
    pub value: String,
    pub tone: RyeosTone,
    pub grow: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosFrameVm {
    pub corners: RyeosFrameCornersVm,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosFrameCornersVm {
    pub visible: bool,
    pub tone: RyeosTone,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RyeosMotionEventVm {
    TileEnter {
        tile_id: String,
    },
    TileExit {
        tile_id: String,
    },
    TileSplit {
        source_tile_id: String,
        new_tile_id: String,
        axis: RyeosSplitAxisVm,
    },
    FocusChanged {
        tile_id: String,
    },
    TabChanged {
        view_set_number: usize,
    },
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosViewSetVm {
    pub view_set_id: crate::ids::ViewSetId,
    pub layout_guard: String,
    pub split_min_ratio: f32,
    pub split_max_ratio: f32,
    /// Projection of the canonical editable tree. Inactive group members stay
    /// mounted but only the selected member's content is projected.
    pub root: Option<RyeosLayoutNodeVm>,
    pub focused_tile: String,
    /// True when the center has no tiles: the renderer draws its empty state
    /// instead of the layout tree.
    pub center_is_empty: bool,
    pub tile_count: usize,
    /// Labels of the levels on the step-in return stack, root-first (the
    /// deepest drill last). Empty at the top of the tree. Renderers draw it as
    /// a breadcrumb — `threads ▸ ar25 ▸ …` — so the operator sees how deep the
    /// execution drill is and that Backspace returns. Each is the level's own
    /// label (the cognition/thread it showed) when known, else the view title.
    /// The current (focused) level is NOT included; it is `lens_label` (or the
    /// focused view's title) as the tail beyond this trail.
    #[serde(default)]
    pub lens_trail: Vec<String>,
    /// Label of the CURRENT focused level (the cognition stepped into, e.g.
    /// `study`), the breadcrumb tail. `None` at the top of the tree, where the
    /// focused view's own title stands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lens_label: Option<String>,
    /// Authored drawing mode of this set. Renderers that implement page
    /// presentation read it here; the others draw the tiled form.
    #[serde(
        default,
        skip_serializing_if = "crate::surface::view_sets::ViewSetPresentation::is_tiled"
    )]
    pub presentation: crate::surface::view_sets::ViewSetPresentation,
    /// Authored page scrolling.
    #[serde(default, skip_serializing_if = "is_false")]
    pub scroll: bool,
    /// Authored step identifier of this set, when it is part of a sequence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<String>,
    /// Where this set stands in its sequence, when it is a step. Its
    /// `entry_token` is the semantic step-entry event: it changes exactly when
    /// the active step changes, never on a redraw or a re-select of the same
    /// step, so a renderer can tell a step just entered from a redraw.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<RyeosStepVm>,
}

/// The projection of a view instance's active input buffer, sourced from the
/// instance's transient buffer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosInputVm {
    pub address: super::model::RyeosInputAddress,
    pub text: String,
    pub cursor: usize,
    #[serde(default)]
    pub focused: bool,
    /// Target strip: `target_label` if authored, else derived from the
    /// bound submit target.
    pub route_label: String,
    pub placeholder: String,
    pub hint: String,
    pub submit_enabled: bool,
    /// Completion suggestions from the input's `completion` source.
    #[serde(default)]
    pub completion: Vec<String>,
    /// This input is a live filter (feeds a source param, no submit): the
    /// renderer composes it as a filter line above its widget rather than
    /// replacing the widget, and Enter activates the focused row.
    #[serde(default)]
    pub live_filter: bool,
    /// The conversation's usage totals ("184K in · 21K out · $1.62 · 7
    /// turns"), drawn as quiet text in the strip. Present only on an input
    /// whose view is a timeline over a response that carries a summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RyeosLayoutNodeVm {
    Split {
        axis: RyeosSplitAxisVm,
        ratio: f32,
        first: Box<RyeosLayoutNodeVm>,
        second: Box<RyeosLayoutNodeVm>,
    },
    Tile {
        group_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_label: Option<String>,
        tabs: Vec<RyeosViewTabVm>,
        instance_key: RyeosViewInstanceKey,
        tile_id: String,
        /// The set's current tile: the one a narrow page shows. It stays
        /// current while a dialog holds focus.
        #[serde(default)]
        current: bool,
        /// Whether this tile holds the shared focus (at most one mount does).
        focused: bool,
        maximized: bool,
        title: String,
        attachment_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        supplement: Option<RyeosViewSupplementVm>,
        intents: Vec<RyeosTileIntentVm>,
        /// Boxed: the view VM dominates the enum's size next to `Split`.
        view: Box<RyeosViewVm>,
        #[serde(default)]
        chrome_hidden: bool,
        #[serde(default)]
        background_transparent: bool,
        /// Present when the tile's view declares an `input` block.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input: Option<RyeosInputVm>,
        /// Present when the tile's view is project-authored (daemon-stamped).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        authorship: Option<super::content::ItemAuthorship>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RyeosSplitAxisVm {
    Horizontal,
    Vertical,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosViewTabVm {
    pub tile_id: String,
    pub title: String,
    pub active: bool,
}

/// Where the active view set stands in its sequence: the sets of the
/// Surface that name the same `sequence`, in the Surface's list order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RyeosStepVm {
    pub sequence: String,
    /// Zero-based.
    pub index: usize,
    pub total: usize,
    pub can_back: bool,
    pub can_forward: bool,
    /// The step-entry event: the active step set's identity. Renderers draw
    /// entry with the reduced-motion form (an instant change, no frames);
    /// the entrance grammar reads this same token when it lands (U-32).
    pub entry_token: u64,
}

impl RyeosStepVm {
    /// The position text a hero's eyebrow carries: `01 / 03`. Digits, not
    /// wording.
    pub fn position(&self) -> String {
        format!("{:02} / {:02}", self.index + 1, self.total)
    }
}

/// The step the `active` set is in, when it names a sequence.
pub fn step_of(
    sets: &[crate::view_set::ViewSet],
    active: &crate::view_set::ViewSet,
) -> Option<RyeosStepVm> {
    let sequence = active.sequence.as_ref()?;
    let steps: Vec<_> = sets
        .iter()
        .filter(|set| set.sequence.as_ref() == Some(sequence))
        .collect();
    let index = steps.iter().position(|set| set.id == active.id)?;
    Some(RyeosStepVm {
        sequence: sequence.clone(),
        index,
        total: steps.len(),
        can_back: index > 0,
        can_forward: index + 1 < steps.len(),
        entry_token: active.id.0,
    })
}

/// The id of the set one step forward (or back) from `active` in its
/// sequence, if there is one.
pub fn step_neighbour(
    sets: &[crate::view_set::ViewSet],
    active: &crate::view_set::ViewSet,
    forward: bool,
) -> Option<crate::ids::ViewSetId> {
    let sequence = active.sequence.as_ref()?;
    let steps: Vec<_> = sets
        .iter()
        .filter(|set| set.sequence.as_ref() == Some(sequence))
        .collect();
    let index = steps.iter().position(|set| set.id == active.id)?;
    let target = if forward {
        index.checked_add(1)?
    } else {
        index.checked_sub(1)?
    };
    steps.get(target).map(|set| set.id)
}

/// Static authored material alongside a view's projected records. Nothing
/// here grants actions or claims a live task state; observations still belong to named sources.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RyeosViewSupplementVm {
    #[serde(default)]
    pub frame_label: String,
    #[serde(default)]
    pub frame_detail: String,
    #[serde(default)]
    pub footer: String,
    #[serde(default)]
    pub footer_rows: Vec<RyeosRowDetailVm>,
    #[serde(default)]
    pub excerpt_title: String,
    #[serde(default)]
    pub excerpt: Vec<RyeosRowDetailVm>,
}

fn view_supplement(
    core: &RyeosCore,
    instance: &RyeosViewInstanceKey,
    view_ref: &str,
) -> Option<RyeosViewSupplementVm> {
    let body = &core.binding_for_instance(instance, view_ref)?.body;
    let value = body.get("supplement")?;
    Some(
        serde_json::from_value(value.clone()).unwrap_or_else(|error| RyeosViewSupplementVm {
            footer: format!("Invalid authored supplement: {error}"),
            ..Default::default()
        }),
    )
}

/// A table's coverage line: the codes the service reported and the sentence
/// the signed wording gives them. Clients draw `label` in `tone` and never
/// draw the codes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RyeosTableCoverageVm {
    pub state: String,
    pub reason: String,
    /// The sentence for this `(state, reason)`, from the signed wording. With
    /// no wording loaded it is the fixed "not known" sentence below.
    pub label: String,
    pub tone: RyeosTone,
}

/// Shown when no signed wording has been read, so a coverage line is never
/// blank and never a raw code. The signed wording's own fallback replaces it
/// whenever the wording is loaded.
pub const COVERAGE_UNKNOWN_LABEL: &str = "This page's coverage is not known.";

/// The wording entry an authored view names for its empty state: `body.empty`
/// is the key of an entry under the signed wording's `reasons`, and `empty`
/// when it names none. Nothing is said when the table has rows, or the wording
/// is not loaded or has no such entry; a client holds no sentence of its own.
fn table_empty_words(
    binding: &ViewBinding,
    total_rows: usize,
    wording: Option<&super::dto::RyeosCoverageWordingDto>,
) -> Option<String> {
    if total_rows != 0 {
        return None;
    }
    let key = binding
        .body
        .get("empty")
        .and_then(Value::as_str)
        .unwrap_or("empty");
    wording?.reasons.get(key).map(|entry| entry.label.clone())
}

fn table_source_coverage(
    binding: &ViewBinding,
    response: &Value,
    wording: Option<&super::dto::RyeosCoverageWordingDto>,
) -> Option<RyeosTableCoverageVm> {
    let path = binding.primary_source()?.1.coverage.as_deref()?;
    let report = super::content::field_path(response, path);
    let state = report
        .and_then(|value| value.get("state"))
        .and_then(Value::as_str)
        .filter(|state| {
            matches!(
                *state,
                "observed" | "complete" | "partial" | "failed" | "unavailable"
            )
        })
        .unwrap_or("unavailable");
    let reason = report
        .and_then(|value| value.get("reason"))
        .and_then(Value::as_str)
        .filter(|reason| {
            !reason.is_empty()
                && reason.len() <= 80
                && reason
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        })
        .unwrap_or("coverage_not_reported");
    let (label, tone) = match wording {
        Some(wording) => {
            let entry = wording.resolve(state, reason);
            (entry.label.clone(), tone_from_name(Some(&entry.tone)))
        }
        None => (COVERAGE_UNKNOWN_LABEL.to_owned(), RyeosTone::Neutral),
    };
    Some(RyeosTableCoverageVm {
        state: state.into(),
        reason: reason.into(),
        label,
        tone,
    })
}

/// Observation status from the existing source owner, separate from the
/// service's collection coverage. Cached rows never establish current success.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosSourceStatusVm {
    pub state: String,
    pub message: String,
    pub stale: bool,
}

/// The stated condition of a map collection against its response, worded by the
/// signed coverage wording. Without loaded wording it reads as the fixed
/// "not known" sentence, never as a code.
fn collection_shape_status(
    core: &RyeosCore,
    collection: Option<&super::content::CollectionBinding>,
    response: &Value,
) -> Option<RyeosSourceStatusVm> {
    let state = super::content::collection_state(collection, response)?;
    let message = core
        .data
        .coverage_wording
        .as_ref()
        .map(|wording| wording.resolve(state.code(), "").label.clone())
        .unwrap_or_else(|| COVERAGE_UNKNOWN_LABEL.to_owned());
    Some(RyeosSourceStatusVm {
        state: state.code().into(),
        message,
        stale: false,
    })
}

/// The coverage a shared read envelope states, worded by the signed coverage
/// wording. A complete answer says nothing; every other state is stated, with
/// the reason's own sentence when the wording has one. Without loaded wording
/// it reads as the fixed "not known" sentence, never as a code.
fn envelope_coverage_status(core: &RyeosCore, response: &Value) -> Option<RyeosSourceStatusVm> {
    let envelope = super::read_envelope::read_envelope(response)?;
    if envelope.state == super::read_envelope::EnvelopeCoverageState::Complete {
        return None;
    }
    let message = core
        .data
        .coverage_wording
        .as_ref()
        .map(|wording| {
            wording
                .resolve(envelope.state.code(), envelope.reason.unwrap_or(""))
                .label
                .clone()
        })
        .unwrap_or_else(|| COVERAGE_UNKNOWN_LABEL.to_owned());
    Some(RyeosSourceStatusVm {
        state: envelope.state.code().into(),
        message,
        stale: false,
    })
}

/// The page facts of a shared read envelope, for a view that says how many
/// rows exist beyond the ones shown.
fn envelope_page(response: &Value) -> Option<RyeosPageVm> {
    let page = super::read_envelope::read_envelope(response)?.page?;
    Some(RyeosPageVm {
        next_cursor: page.next_cursor,
        total: page.total,
        total_basis: page.total_basis,
    })
}

/// How many rows a source holds in all, as its read envelope states it. The
/// cursor is the client's to hold; no paging control reads it yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RyeosPageVm {
    pub next_cursor: Option<String>,
    pub total: Option<u64>,
    pub total_basis: super::read_envelope::EnvelopeTotalBasis,
}

/// The stated partial coverage of a source cut at the shared row limit. The
/// sentence is the signed wording's `source_row_limit` reason, with `{limit}`
/// and `{total}` filled in. Without loaded wording there is no limit to cut at.
fn row_cut_status(
    core: &RyeosCore,
    cut: Option<super::content::RowCut>,
) -> Option<RyeosSourceStatusVm> {
    let cut = cut?;
    // Rows wait for the signed bound, so a source with rows and no wording yet
    // reads as loading, never as empty.
    let Some(wording) = core.data.coverage_wording.as_ref() else {
        return Some(RyeosSourceStatusVm {
            state: "loading".into(),
            message: "Waiting for source".into(),
            stale: false,
        });
    };
    let message = wording
        .resolve("partial", ROW_CUT_REASON)
        .label
        .replace("{limit}", &cut.limit.to_string())
        .replace("{total}", &cut.total.to_string());
    Some(RyeosSourceStatusVm {
        state: "partial".into(),
        message,
        stale: false,
    })
}

/// The signed wording reason for a source cut at the row limit.
const ROW_CUT_REASON: &str = "source_row_limit";

/// What the `unresolved` state says: nothing can be read until a subject,
/// selection or project the view needs is there.
const UNRESOLVED_MESSAGE: &str = "Source subject or required context is unresolved";

fn source_status(core: &RyeosCore, key: &str) -> Option<RyeosSourceStatusVm> {
    let cached = core.data.sources.contains_key(key);
    if core
        .data
        .source_unresolved
        .get(key)
        .copied()
        .unwrap_or(false)
    {
        return Some(RyeosSourceStatusVm {
            state: "unresolved".into(),
            message: UNRESOLVED_MESSAGE.into(),
            stale: cached,
        });
    }
    if let Some(error) = core.data.source_errors.get(key) {
        return Some(RyeosSourceStatusVm {
            state: "failed".into(),
            // The service's own sentence; its code is for logs, not for the
            // person reading the tile.
            message: error.message.clone(),
            stale: cached,
        });
    }
    let refreshing = core
        .data
        .source_epoch
        .get(key)
        .zip(core.data.source_stored_epoch.get(key))
        .is_some_and(|(requested, stored)| requested > stored);
    if refreshing || !cached {
        return Some(RyeosSourceStatusVm {
            state: if cached { "refreshing" } else { "loading" }.into(),
            message: if cached {
                "Refreshing source"
            } else {
                "Waiting for source"
            }
            .into(),
            stale: cached,
        });
    }
    None
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RyeosViewVm {
    Field {
        field: Box<super::field::RyeosFieldVm>,
    },
    Text {
        title: String,
        lines: Vec<RyeosTextLineVm>,
        position: RyeosTextPositionVm,
    },
    /// Bounded textual document content projected from an admitted source.
    /// The view definition names the response fields; this primitive does not
    /// know about files, knowledge items or any other product-specific owner.
    Document {
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_status: Option<RyeosSourceStatusVm>,
        path: String,
        content: String,
        truncated: bool,
        provenance: String,
    },
    /// The generic content widget surface: every bound view renders
    /// through rows (typed widget variants arrive with the render pass).
    Rows {
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_status: Option<RyeosSourceStatusVm>,
        columns: Vec<String>,
        /// Total selectable rows in the source collection. `rows` may be a
        /// render window around the cursor for large lists.
        #[serde(default)]
        total_rows: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provenance: Option<String>,
        #[serde(default)]
        affordance_hints: Vec<String>,
        rows: Vec<RyeosRowVm>,
    },
    Timeline {
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_status: Option<RyeosSourceStatusVm>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provenance: Option<String>,
        #[serde(default)]
        affordance_hints: Vec<String>,
        entries: Vec<RyeosTimelineEntryVm>,
        /// The status lane below the transcript. Renderers reserve its height
        /// whether or not it is present.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lane: Option<RyeosTimelineLaneVm>,
        /// Pending asks docked below the lane, directly above the composer.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        dock: Vec<RyeosTimelineDockVm>,
        /// The thread the timeline follows, for the tile's right note.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thread_id: Option<String>,
        /// Stable semantic identity per visible entry. Source-backed entries
        /// use their source event key; presentation-only entries use a digest
        /// of their semantic content.
        #[serde(default)]
        entry_ids: Vec<String>,
        /// The role of each visible entry (parallel to `entries`): its entry
        /// type, `cluster` or `recap`; `status` for presentation-only lines.
        /// With `RyeosTimelineEntryVm::label` it is what a screen reader
        /// announces.
        #[serde(default)]
        entry_roles: Vec<String>,
        /// The exact list cursor coordinate for each visible entry. Timeline
        /// cursors count visible entries from the bottom, unlike rows/tables.
        #[serde(default)]
        entry_cursors: Vec<usize>,
        #[serde(default)]
        entry_arrived_at_ms: Vec<Option<u64>>,
        /// Call-tree indent depth per entry (parallel to `entries`): a graph
        /// node's tool calls and its directive/sub-graph fork nest one level
        /// under the node. Empty or shorter than `entries` renders flat (depth
        /// 0) — the renderer never trusts the index.
        #[serde(default)]
        entry_indents: Vec<u8>,
        /// The entry under the point (absolute index into `entries`), for
        /// highlight + scroll. Derived from the tile cursor, which the feed
        /// reads as distance-from-bottom (0 = newest), so the point sits at
        /// the tail by default and arrow-up walks back into history.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selected: Option<usize>,
        /// The foldable turn-section the point sits in, if any — what a fold
        /// key toggles. `None` when the point is in unfoldable content.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fold_section: Option<usize>,
        /// Whether each visible entry can be expanded in place (parallel to
        /// `entries`). Timeline expansion uses the same local state as row
        /// expansion, keyed by the source event's stable identity.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        entry_expandable: Vec<bool>,
        /// Whether each visible entry is currently expanded (parallel to
        /// `entries`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        entry_expanded: Vec<bool>,
        /// Detail rows for each visible entry (parallel to `entries`). Empty
        /// vectors mean either collapsed or not expandable.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        entry_details: Vec<Vec<RyeosRowDetailVm>>,
    },
    /// A foldable multi-section list — the magit-style status surface: one
    /// widget over many datasets, each section a titled, collapsible group of
    /// rows. The engine knows the `sections` widget vocabulary; the specific
    /// sections (threads/bundles/node/…) are declared by the bound view, never
    /// named here (no fire-sword). Rows reuse `RyeosRowVm`, so per-row intents
    /// come for free.
    Sections {
        title: String,
        sections: Vec<RyeosSectionVm>,
        /// The section the point sits in — what a fold key toggles. `None`
        /// when there is no point (empty view).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fold_section: Option<usize>,
    },
    /// A real column table — the typed list surface for the non-chat lenses
    /// (threads/bundles/schedules/…): aligned cells under headers rather than
    /// the rows widget's primary/secondary/meta. The engine knows the `table`
    /// widget vocabulary; the columns + their field projections are declared by
    /// the bound view (no fire-sword). Rows carry per-row intents like the rows
    /// widget.
    Table {
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_status: Option<RyeosSourceStatusVm>,
        columns: Vec<String>,
        /// What each column holds, parallel to `columns`; clients choose font,
        /// dimming, alignment and width from it.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        column_roles: Vec<super::content::ColumnRole>,
        /// Each column's signed drop priority, parallel to `columns`; `None`
        /// leaves the column to its role's default drop order. Empty when no
        /// column signs one.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        column_priorities: Vec<Option<u8>>,
        /// Total selectable rows in the source collection. `rows` may be a
        /// render window around the cursor for large lists.
        #[serde(default)]
        total_rows: usize,
        /// The page facts a shared read envelope reports: the next cursor, and
        /// how many rows exist and on what basis. Absent for any other source.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        page: Option<RyeosPageVm>,
        /// Service-reported collection coverage, separate from rendered row
        /// count. An absent or malformed report never implies completeness.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        coverage: Option<RyeosTableCoverageVm>,
        /// What an empty table says in place of rows: a sentence of the signed
        /// wording, named by the view's `body.empty` (the wording's `empty`
        /// entry when the view names none). Present only when the table has no
        /// rows and the wording is loaded and holds the entry.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        empty: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provenance: Option<String>,
        #[serde(default)]
        affordance_hints: Vec<String>,
        rows: Vec<RyeosTableRowVm>,
    },
    /// One record drawn large: the `hero` widget.
    Hero {
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_status: Option<RyeosSourceStatusVm>,
        hero: Box<super::hero::RyeosHeroVm>,
    },
    Placeholder {
        title: String,
        message: String,
    },
    RequiredSubject {
        title: String,
        input: String,
        facets: Vec<String>,
        actions: Vec<RyeosTileIntentVm>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosTextLineVm {
    pub text: String,
    pub tone: RyeosTone,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RyeosTextPositionVm {
    pub x: f32,
    pub y: f32,
}

/// One row of a `Table` view: a cell per declared column, plus the per-row
/// tone/intent/selection the rows widget also carries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosTableRowVm {
    pub id: String,
    /// Exact cursor coordinate in the current complete projection. Render
    /// windows must never make their local array index look authoritative.
    #[serde(default)]
    pub cursor: usize,
    pub cells: Vec<String>,
    /// Structural position when the table declares `projections.hierarchy`.
    /// Renderers derive connector glyphs from this generic shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hierarchy: Option<RyeosTableHierarchyVm>,
    /// Per-cell tone overrides, parallel to `cells` (`None` = inherit the row
    /// tone). Present only when at least one column declares a `tone` block,
    /// so tables without per-column tones pay nothing on the wire.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cell_tones: Vec<Option<RyeosTone>>,
    pub tone: RyeosTone,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<RyeosUiIntent>,
    #[serde(default)]
    pub selected: bool,
    #[serde(default)]
    pub expandable: bool,
    #[serde(default)]
    pub expanded: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detail: Vec<RyeosRowDetailVm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_at_ms: Option<u64>,
    /// The change's tone when it crossed a tone boundary (or the row just
    /// arrived) — renderers flash in this color instead of generic accent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_tone: Option<RyeosTone>,
    /// The row's raw record — base-only (not serialized to clients). Overlays
    /// rebuilds the row's non-activate affordances (e.g. Cancel) from it, so row
    /// management is reachable. Skipped to avoid duplicating every record into
    /// the per-row wire payload.
    #[serde(skip)]
    pub raw: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosTableHierarchyVm {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestor_continues: Vec<bool>,
    pub is_last: bool,
    pub has_children: bool,
    pub collapsed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosRowDetailVm {
    pub field: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tone: Option<RyeosTone>,
}

/// One titled, collapsible group within a `Sections` view. `count` is the
/// section's total even when `collapsed` hides the rows, so the header can
/// report it without the rows being present.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosSectionVm {
    /// Stable semantic identity of the authored section.
    pub id: String,
    /// Flat cursor coordinate of the section's header/first point.
    #[serde(default)]
    pub cursor: usize,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_status: Option<RyeosSourceStatusVm>,
    pub count: usize,
    #[serde(default)]
    pub collapsed: bool,
    /// The point is on this section's header. Only a collapsed section's
    /// header is a point (it has no visible rows to land on); the highlight
    /// lets the operator see what a fold key would re-expand.
    #[serde(default)]
    pub header_selected: bool,
    pub rows: Vec<RyeosRowVm>,
}

/// What only a launcher record carries: the library group it is listed under,
/// and why it cannot be chosen here when it cannot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosLaunchRowVm {
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// A choice of where the staged view lands, not a view of its own.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub place: bool,
    /// The view whose places are showing: its row stays marked while the
    /// choice moves to a place.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub staged: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct RyeosRowVm {
    pub id: String,
    /// Exact cursor coordinate in the current complete projection. Render
    /// windows must never make their local array index look authoritative.
    #[serde(default)]
    pub cursor: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glyph: Option<String>,
    pub primary: String,
    pub secondary: Option<String>,
    pub meta: Option<String>,
    pub kind: Option<String>,
    pub intent: Option<RyeosUiIntent>,
    pub tone: RyeosTone,
    pub selected: bool,
    #[serde(default)]
    pub expandable: bool,
    #[serde(default)]
    pub expanded: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detail: Vec<RyeosRowDetailVm>,
    /// Set on a launcher record only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<RyeosLaunchRowVm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_at_ms: Option<u64>,
    /// The change's tone when it crossed a tone boundary (or the row just
    /// arrived) — renderers flash in this color instead of generic accent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_tone: Option<RyeosTone>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosNoticeVm {
    pub id: String,
    pub message: String,
    pub tone: RyeosTone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RyeosTone {
    Good,
    Warn,
    Danger,
    #[default]
    Neutral,
    Accent,
}

pub fn build_view_model(core: &RyeosCore) -> RyeosViewModel {
    let session = session_vm(core);
    let health = health_label(core);
    let view_set = view_set_vm(core);
    let chrome = RyeosChromeVm {
        title: "RyeOS".to_string(),
        subtitle: subtitle(core),
        health_label: health.clone(),
        health_tone: tone_for_health(&health),
    };
    let route = core.focused_input_route();
    let tail_url = route
        .chain_root
        .as_ref()
        .map(|root| format!("/ui/events/chain/{root}"));
    RyeosViewModel {
        schema_version: "ryeos.ui.vm.v4".to_string(),
        generation: core.generation,
        now_ms: core.runtime.now_ms,
        tail_thread_id: route.thread,
        tail_chain_root_id: route.chain_root,
        tail_url,
        presentation: presentation_vm(core, &chrome, view_set.as_ref()),
        session,
        chrome,
        view_set,
        dialogs: mounted_dialogs(core),
        notices: core.notices_vm(),
        transport: transport_vm(core),
        effect_failures: effect_failures_vm(core),
        overlay: overlay_vm(core),
        rename: core.rename_request.clone(),
    }
}

fn overlay_vm(core: &RyeosCore) -> RyeosOverlayVm {
    let mut overlay = core.ui.overlay.clone();
    overlay.key_hints = super::keymap::overlay_key_hints();
    overlay
}

fn transport_vm(core: &RyeosCore) -> RyeosTransportVm {
    RyeosTransportVm {
        freshness: core.runtime.transport.overall_freshness(),
        last_observed_at_ms: core.runtime.transport.last_observed_at_ms(),
        channels: core
            .runtime
            .transport
            .channels
            .iter()
            .map(|(channel, state)| RyeosTransportChannelVm {
                channel: *channel,
                freshness: state.freshness,
                last_observed_at_ms: state.last_observed_at_ms,
                error: state.error.clone(),
            })
            .collect(),
    }
}

fn effect_failures_vm(core: &RyeosCore) -> Vec<RyeosEffectFailureVm> {
    core.ui
        .effect_failures
        .iter()
        .map(|(effect_id, error)| RyeosEffectFailureVm {
            effect_id: *effect_id,
            error: error.clone(),
        })
        .collect()
}

fn presentation_vm(
    core: &RyeosCore,
    chrome: &RyeosChromeVm,
    view_set: Option<&RyeosViewSetVm>,
) -> RyeosPresentationVm {
    let version = ryeos_version(core);
    // Chrome follows the current Surface's admitted declaration, not a cached
    // style from a different Surface or a tab's subject binding.
    let border = core
        .active_surface_attachment()
        .and_then(|attachment| attachment.presentation.definition.surface())
        .map(|surface| surface.style.border)
        .unwrap_or_default();
    RyeosPresentationVm {
        schema_version: "ryeos.ui.presentation.v1".to_string(),
        theme: RyeosThemeVm {
            id: core
                .data
                .theme_preference
                .clone()
                .unwrap_or_else(|| crate::theme_preference::SYSTEM.to_string()),
            tone: RyeosTone::Accent,
            catalogue: core.data.theme_catalogue.clone(),
            grounds: surface_grounds_vm(core),
        },
        chrome: RyeosPresentationChromeVm {
            title: "Rye OS".to_string(),
            version_label: format!("RYE OS - {version}"),
            border: border.name().to_string(),
            top_bar: top_bar_vm(core),
            status_bar: status_bar_vm(chrome, core),
            switcher: switcher_vm(core),
        },
        metrics: presentation_metrics_vm(core, view_set),
        frame: RyeosFrameVm {
            corners: RyeosFrameCornersVm {
                visible: true,
                tone: RyeosTone::Accent,
            },
        },
        motion: core.ui.motion.clone(),
    }
}

/// The active Surface's ground in every theme that names one, by theme ref.
/// This is the theme tier of the ground's precedence; the tiers above
/// it (principal choice, node operator, the Surface's own binding) are
/// consulted ahead of it when they exist, and the flat Surface is the tier
/// below. A ground whose binding failed stays an `unavailable` entry here, so
/// no lower tier stands in for it.
fn surface_grounds_vm(core: &RyeosCore) -> BTreeMap<String, RyeosGroundVm> {
    let (Some(catalogue), Some(attachment)) = (
        core.data.theme_catalogue.as_ref(),
        core.active_surface_attachment(),
    ) else {
        return BTreeMap::new();
    };
    catalogue
        .themes
        .iter()
        .filter_map(|theme| {
            let ground = theme.surface_grounds.get(&attachment.root_ref)?;
            Some((
                theme.theme_ref.clone(),
                RyeosGroundVm {
                    picture: ground.picture.clone(),
                    picture_state: ground.picture_state.clone(),
                    origin: GROUND_ORIGIN_THEME.to_string(),
                },
            ))
        })
        .collect()
}

/// The active Surface's declared style, or the defaults when there is none.
fn active_surface_style(core: &RyeosCore) -> crate::surface::SurfaceStyleSpec {
    core.active_surface_attachment()
        .and_then(|attachment| attachment.presentation.definition.surface())
        .map(|surface| surface.style)
        .unwrap_or_default()
}

/// Whether the work selected in a view set is in one of the daemon's chain
/// lists. None when attention is unavailable, the view set has no selected
/// work, or the list was cut short (no claim rather than a wrong one).
fn tab_has_work<'a>(
    core: &'a RyeosCore,
    view_set_id: crate::ids::ViewSetId,
    list: impl Fn(&'a crate::ui::dto::RyeosAttentionDto) -> (&'a Vec<String>, bool),
) -> Option<bool> {
    let attention = core.data.attention.as_ref()?;
    let (chains, truncated) = list(attention);
    if truncated {
        return None;
    }
    let work = core.selection_value_in_view_set(view_set_id, "selection.work")?;
    let chain = work.get("chain_root")?.as_str()?;
    Some(chains.iter().any(|candidate| candidate == chain))
}

fn switcher_vm(core: &RyeosCore) -> RyeosSwitcherVm {
    use crate::surface::SwitcherEdgeSpec;
    RyeosSwitcherVm {
        edge: match active_surface_style(core).switcher {
            SwitcherEdgeSpec::Left => RyeosEdgeVm::Left,
            SwitcherEdgeSpec::Top => RyeosEdgeVm::Top,
            SwitcherEdgeSpec::Right => RyeosEdgeVm::Right,
            SwitcherEdgeSpec::Hidden => RyeosEdgeVm::Hidden,
        },
    }
}

fn status_bar_edge(core: &RyeosCore) -> RyeosEdgeVm {
    use crate::surface::StatusBarEdgeSpec;
    match active_surface_style(core).status_bar {
        StatusBarEdgeSpec::Bottom => RyeosEdgeVm::Bottom,
        StatusBarEdgeSpec::Top => RyeosEdgeVm::Top,
        StatusBarEdgeSpec::Hidden => RyeosEdgeVm::Hidden,
    }
}

fn top_bar_vm(core: &RyeosCore) -> RyeosTopBarVm {
    let view_set_tabs = core
        .active_surface_attachment()
        .and_then(|attachment| attachment.presentation.definition.surface())
        .is_some_and(|surface| surface.style.view_set_tabs);
    RyeosTopBarVm {
        visible: core.active_surface().is_some() && (view_set_tabs || core.ui.top_status_visible),
        tabs: core
            .active_surface_view_sets()
            .unwrap_or(&[])
            .iter()
            .enumerate()
            .map(|(index, view_set)| RyeosViewSetTabVm {
                view_set_id: view_set.id,
                number: index + 1,
                title: view_set.title.clone(),
                active: core
                    .active_view_set()
                    .is_some_and(|active| active.id == view_set.id),
                tile_count: view_set.tile_ids().len(),
                needs_you: tab_has_work(core, view_set.id, |counts| {
                    (&counts.counts.chains, counts.counts.chains_truncated)
                }),
                running: tab_has_work(core, view_set.id, |counts| {
                    (&counts.running.chains, counts.running.chains_truncated)
                }),
            })
            .collect(),
        add_tab: active_surface_style(core).add_tab,
    }
}

/// Human labels are authored content, not item identifiers. Use the same
/// precedence for group tabs, slots and widget headings.
fn view_title<'a>(
    core: &'a RyeosCore,
    instance: &RyeosViewInstanceKey,
    view_ref: &'a str,
) -> &'a str {
    core.binding_for_instance(instance, view_ref)
        .and_then(|binding| {
            [binding.title.as_deref(), binding.name.as_deref()]
                .into_iter()
                .flatten()
                .map(str::trim)
                .find(|label| !label.is_empty())
        })
        .unwrap_or("Untitled view")
}

fn tile_title(core: &RyeosCore, tile: &crate::view_set::TileState) -> String {
    view_title(core, &tile.instance_key, &tile.view.view_ref).to_owned()
}

fn presentation_metrics_vm(
    core: &RyeosCore,
    view_set: Option<&RyeosViewSetVm>,
) -> RyeosPresentationMetricsVm {
    let thread_count = core
        .data
        .threads
        .as_ref()
        .map(|threads| threads.threads.len())
        .unwrap_or_else(|| {
            core.data
                .dimension
                .as_ref()
                .map(|dimension| dimension.threads.active_count.max(0) as usize)
                .unwrap_or_default()
        });
    let project_count = core
        .data
        .projects
        .as_ref()
        .map(|projects| projects.projects.len())
        .unwrap_or_default();
    let service_count = core
        .data
        .dimension
        .as_ref()
        .map(|dimension| dimension.local_node.services.len())
        .unwrap_or_default();
    let schedule_count = core
        .data
        .dimension
        .as_ref()
        .map(|dimension| dimension.schedules.total)
        .unwrap_or_default();
    let active_thread_count = core
        .data
        .dimension
        .as_ref()
        .map(|dimension| dimension.threads.active_count)
        .unwrap_or_default();
    let activity_level = presentation_activity_level(
        view_set.map_or(0, |set| set.tile_count),
        core.ui.motion.len(),
        core.ui.loading.len(),
        active_thread_count,
        core.runtime.activity_pulse,
    );

    RyeosPresentationMetricsVm {
        tile_count: view_set.map_or(0, |set| set.tile_count),
        thread_count,
        project_count,
        service_count,
        schedule_count,
        active_thread_count,
        activity_level,
    }
}

fn presentation_activity_level(
    tile_count: usize,
    motion_count: usize,
    loading_count: usize,
    active_thread_count: i64,
    activity_pulse: f32,
) -> f32 {
    let active_threads = active_thread_count.max(0) as f32;
    ((tile_count as f32 * 0.12)
        + (motion_count as f32 * 0.22)
        + (loading_count as f32 * 0.18)
        + (active_threads * 0.18)
        + activity_pulse.clamp(0.0, 1.0) * 0.35)
        .clamp(0.0, 1.0)
}

fn status_bar_vm(_chrome: &RyeosChromeVm, core: &RyeosCore) -> RyeosStatusBarVm {
    let edge = status_bar_edge(core);
    let key_hints = super::keymap::key_hints(
        core.focused_view_instance_key()
            .and_then(|instance| core.retained_lens_frames.get(&instance))
            .is_some_and(|frames| !frames.is_empty()),
    );
    // This is quiet interaction chrome, not a second diagnostics dashboard.
    // Root-session project and execution counters become actively misleading
    // once exact mounted attachments span projects.
    // Node health belongs to the top line; the foot remains interaction chrome.
    // The one count it carries is the attention queue's, exactly as the daemon
    // counted it: one segment per kind that has items, in the config's order.
    // A queue that could not be read is said so: no counts would read as an
    // empty queue. Counts from an earlier answer stay, as stale rows do.
    let segments = match (&core.data.attention, surface_role_failed(core, "attention")) {
        (Some(attention), _) => attention
            .counts
            .by_kind
            .iter()
            .filter(|kind| kind.count > 0)
            .map(|kind| RyeosStatusSegmentVm {
                id: format!("attention:{}", kind.kind),
                label: Some(kind.label.clone()),
                value: kind.count.to_string(),
                tone: tone_from_name(Some(&kind.tone)),
                grow: false,
            })
            .collect(),
        (None, true) => vec![RyeosStatusSegmentVm {
            id: "attention:unavailable".to_string(),
            label: Some("attention".to_string()),
            value: "unavailable".to_string(),
            tone: RyeosTone::Warn,
            grow: false,
        }],
        (None, false) => Vec::new(),
    };
    RyeosStatusBarVm {
        // The operator's toggle can hide the bar; it never reveals one the
        // Surface hides.
        visible: core.ui.bottom_status_visible && edge != RyeosEdgeVm::Hidden,
        segments,
        key_hints,
        edge,
        first_run: false,
        energy: core.runtime.activity_pulse.clamp(0.0, 1.0),
        attention: (core.runtime.now_ms < core.runtime.attention_until_ms)
            .then_some(RyeosTone::Warn),
    }
}

/// Whether the last fetch of the active Surface's own source with `role`
/// failed or was refused.
fn surface_role_failed(core: &RyeosCore, role: &str) -> bool {
    let Some(composition) = core.presentation.as_ref() else {
        return false;
    };
    let Some(surface) = composition.active_surface() else {
        return false;
    };
    let Some(attachment) = core
        .binding_attachments
        .get(&surface.binding().binding_attachment_id)
    else {
        return false;
    };
    attachment
        .surface_sources
        .iter()
        .filter(|(_, source)| source.role.as_deref() == Some(role))
        .any(|(channel, _)| {
            let key = super::source_key::RyeosSurfaceSourceKey {
                presentation_id: composition.id().clone(),
                surface_instance_id: surface.id().clone(),
                channel: channel.clone(),
            }
            .encode();
            core.data.source_errors.contains_key(&key)
        })
}

fn view_set_vm(core: &RyeosCore) -> Option<RyeosViewSetVm> {
    let view_set = core.active_view_set()?;
    let center_is_empty = view_set.center_is_empty();
    Some(RyeosViewSetVm {
        view_set_id: view_set.id,
        layout_guard: core.layout_guard(),
        split_min_ratio: crate::layout::MIN_SPLIT_RATIO,
        split_max_ratio: crate::layout::MAX_SPLIT_RATIO,
        root: view_set
            .presentation_layout()
            .map(|layout| layout_node_vm(&layout, core)),
        focused_tile: tile_id_text(view_set.focused_tile),
        center_is_empty,
        tile_count: view_set.tile_ids().len(),
        presentation: view_set.presentation,
        scroll: view_set.scroll,
        sequence: view_set.sequence.clone(),
        step: core
            .active_surface_view_sets()
            .and_then(|sets| step_of(sets, view_set)),
        lens_trail: core
            .focused_view_instance_key()
            .and_then(|instance| core.retained_lens_frames.get(&instance))
            .into_iter()
            .flatten()
            .map(|frame| {
                frame.label.clone().unwrap_or_else(|| {
                    core.binding_attachments
                        .get(&frame.binding.binding_attachment_id)
                        .filter(|retained| {
                            retained.descriptor.binding_generation
                                == frame.binding.binding_generation
                                && retained.descriptor.binding_digest
                                    == frame.binding.binding_digest
                        })
                        .and_then(|retained| retained.views.get(&frame.view_ref))
                        .and_then(|binding| binding.title.as_ref().or(binding.name.as_ref()))
                        .map(|title| title.trim())
                        .filter(|title| !title.is_empty())
                        .map(str::to_owned)
                        .unwrap_or_else(|| frame.view_ref.clone())
                })
            })
            .collect(),
        lens_label: core
            .focused_view_instance_key()
            .and_then(|instance| core.retained_lens_labels.get(&instance))
            .cloned()
            .flatten(),
    })
}

/// Per-instance row-local UI state a bound view projects with — named
/// fields so the two BTreeSet-shaped members can't be transposed.
#[derive(Clone, Copy, Default)]
struct RowLocalState<'a> {
    cursor: Option<usize>,
    collapsed: Option<&'a std::collections::BTreeSet<usize>>,
    timeline_folds: Option<&'a std::collections::BTreeMap<String, bool>>,
    expanded_rows: Option<&'a std::collections::BTreeSet<String>>,
    collapsed_tree_rows: Option<&'a std::collections::BTreeSet<String>>,
    changed_rows: Option<&'a std::collections::BTreeMap<String, crate::view_set::RowFlash>>,
}

fn mounted_selected_state<'a>(
    core: &'a RyeosCore,
    instance_key: &RyeosViewInstanceKey,
) -> RowLocalState<'a> {
    match core.mounted_local_state(instance_key) {
        Some(crate::view_set::ViewLocalState::GenericList {
            cursor,
            collapsed,
            timeline_folds,
            expanded_rows,
            collapsed_tree_rows,
            changed_rows,
            ..
        }) => RowLocalState {
            cursor: Some(*cursor),
            collapsed: Some(collapsed),
            timeline_folds: Some(timeline_folds),
            expanded_rows: Some(expanded_rows),
            collapsed_tree_rows: Some(collapsed_tree_rows),
            changed_rows: Some(changed_rows),
        },
        _ => RowLocalState::default(),
    }
}

/// The input prompt VM for a view instance, if its binding declares an
/// `input` block. Re-sources the active transient buffer; layout-neutral.
fn instance_input_vm(
    core: &RyeosCore,
    instance_key: &RyeosViewInstanceKey,
    view_ref: &str,
) -> Option<RyeosInputVm> {
    let binding = core.binding_for_instance(instance_key, view_ref)?;
    let input = binding.input.as_ref()?;
    let key = core.input_key_for(instance_key.clone(), view_ref, input)?;
    input_vm(core, &key, view_ref, input)
}

/// Render a content-bound view: binding + source response -> widget VM.
/// Pure projection; unknown widgets and missing data degrade honestly.
pub(super) fn bound_view_vm(core: &RyeosCore, tile_id: TileId, view_ref: &str) -> RyeosViewVm {
    let Some(view_set) = core.active_view_set() else {
        return RyeosViewVm::Placeholder {
            title: String::new(),
            message: "View set is no longer mounted".into(),
        };
    };
    let (expanded_rows, collapsed_tree_rows, changed_rows) = selected_row_state(core, tile_id);
    let Some(tile) = view_set.tiles.get(&tile_id) else {
        return RyeosViewVm::Placeholder {
            title: String::new(),
            message: "View is no longer mounted".into(),
        };
    };
    let instance_key = tile.instance_key.clone();
    bound_view_vm_keyed(
        core,
        &instance_key,
        RowLocalState {
            cursor: selected_cursor(core, tile_id),
            collapsed: selected_collapsed(core, tile_id),
            timeline_folds: selected_timeline_folds(core, tile_id),
            expanded_rows,
            collapsed_tree_rows,
            changed_rows,
        },
        view_ref,
    )
}

fn bound_view_vm_keyed(
    core: &RyeosCore,
    instance_key: &RyeosViewInstanceKey,
    local: RowLocalState<'_>,
    view_ref: &str,
) -> RyeosViewVm {
    let RowLocalState {
        cursor,
        collapsed,
        timeline_folds,
        expanded_rows,
        collapsed_tree_rows,
        changed_rows,
    } = local;
    let Some(binding) = core.binding_for_instance(instance_key, view_ref) else {
        return RyeosViewVm::Placeholder {
            title: view_ref.to_string(),
            message: format!("view {view_ref} is not embedded in the effective surface"),
        };
    };
    if let Some((input, facets)) = core.unresolved_required_subject(instance_key) {
        return RyeosViewVm::RequiredSubject {
            title: "Subject required".into(),
            actions: required_subject_actions(core, instance_key, &facets),
            input,
            facets,
        };
    }
    // A binding that failed to parse/validate shows its reason, not its
    // (absent) content — honest degrade, not a silent "not embedded".
    if let Some(reason) = &binding.degraded {
        return RyeosViewVm::Placeholder {
            title: view_ref.to_string(),
            message: reason.clone(),
        };
    }
    if binding.local_projection.is_some() {
        return super::local_projection::project(core, instance_key, binding);
    }
    let primary_source = binding.primary_source();
    let source_key = primary_source.map(|(channel, _)| {
        super::source_key::RyeosSourceInstanceKey::named(instance_key.clone(), channel).encode()
    });
    // Widgets that do not read a per-tile source response dispatch before
    // the source-required arms below.
    match binding.widget.as_str() {
        "field" => {
            return RyeosViewVm::Field {
                field: Box::new(project_field_vm(core, instance_key, view_ref, binding)),
            };
        }
        "sections" => {
            // A sections view reads one typed source channel per section, not
            // the default response below, so it assembles here ahead of the
            // source-required arms.
            let title = view_title(core, instance_key, view_ref).to_owned();
            if binding.sections.is_empty() {
                return RyeosViewVm::Placeholder {
                    title,
                    message: "sections view declares no sections".to_string(),
                };
            }
            // One flat point list walks top-down across sections: an expanded
            // section contributes its rows, a collapsed section contributes a
            // single header point (so it stays addressable to re-expand). The
            // tile cursor addresses that flat index; `fold_section` is the
            // section the point lands in — what a fold key toggles.
            let folds = collapsed;
            let mut flat = 0usize;
            let mut fold_section = None;
            let mut sections = Vec::with_capacity(binding.sections.len());
            for (index, section) in binding.sections.iter().enumerate() {
                let section_cursor = flat;
                let is_collapsed = folds.is_some_and(|set| set.contains(&index));
                // Row activation per section: the section names an affordance
                // (in the host binding's `affordances`) the same way the rows
                // widget's `selection.activate` does — validated identically.
                let activate = section.activate.as_ref().filter(|affordance_id| {
                    binding
                        .affordances
                        .iter()
                        .find(|a| {
                            a.get("id").and_then(|v| v.as_str()) == Some(affordance_id.as_str())
                        })
                        .is_some_and(|affordance| {
                            super::content::validate_affordance_placeholders(
                                affordance,
                                super::content::Producer::Selection,
                            )
                            .is_ok()
                        })
                });
                let key = super::source_key::RyeosSourceInstanceKey::named(
                    instance_key.clone(),
                    &section.source_channel,
                )
                .encode();
                let records = core
                    .data
                    .sources
                    .get(&key)
                    .map(|response| {
                        super::content::project_section_limited(
                            section,
                            response,
                            core.data.source_row_limit(),
                        )
                    })
                    .unwrap_or_default();
                let expand_fields =
                    super::content::expand_fields_from_projection(&section.projection);
                let count = records.len();
                let mut header_selected = false;
                let mut rows = Vec::new();
                if is_collapsed {
                    // The collapsed section is one point: its header.
                    if cursor == Some(flat) {
                        header_selected = true;
                        fold_section = Some(index);
                    }
                    flat += 1;
                } else {
                    rows.reserve(count);
                    for record in records {
                        let row_key = format!(
                            "{index}:{}",
                            super::model::projected_row_key(
                                &record.raw,
                                rows.len(),
                                &section.projection,
                            )
                        );
                        let expanded =
                            expanded_rows.is_some_and(|expanded| expanded.contains(&row_key));
                        let selected = cursor == Some(flat);
                        if selected {
                            fold_section = Some(index);
                        }
                        flat += 1;
                        rows.push(RyeosRowVm {
                            id: format!("{view_ref}#{row_key}"),
                            cursor: flat - 1,
                            glyph: section
                                .projection
                                .get("glyph")
                                .and_then(Value::as_str)
                                .and_then(|path| super::content::field_text(&record.raw, path)),
                            primary: record.primary,
                            secondary: section
                                .projection
                                .get("secondary")
                                .and_then(Value::as_str)
                                .and_then(|path| super::content::field_text(&record.raw, path)),
                            meta: record.meta,
                            kind: None,
                            intent: activate.and_then(|affordance_id| {
                                let affordance = binding.affordances.iter().find(|item| {
                                    item.get("id").and_then(serde_json::Value::as_str)
                                        == Some(affordance_id)
                                })?;
                                super::content::affordance_eligibility(affordance, &record.raw)
                                    .enabled
                                    .then(|| RyeosUiIntent::InvokeAffordance {
                                        instance_key: instance_key.clone(),
                                        view_ref: view_ref.to_string(),
                                        affordance_id: affordance_id.clone(),
                                        record: record.raw.clone(),
                                    })
                            }),
                            tone: tone_from_name(record.tone.as_deref()),
                            selected,
                            expandable: !expand_fields.is_empty(),
                            expanded,
                            detail: if expanded {
                                detail_vm(&record.raw, &expand_fields)
                            } else {
                                Vec::new()
                            },
                            launch: None,
                            changed_at_ms: None,
                            changed_tone: None,
                        });
                    }
                }
                sections.push(RyeosSectionVm {
                    id: section_identity(view_ref, section),
                    cursor: section_cursor,
                    title: section.title.clone(),
                    source_status: source_status(core, &key).or_else(|| {
                        let response = core.data.sources.get(&key)?;
                        collection_shape_status(core, section.collection.as_ref(), response)
                            .or_else(|| envelope_coverage_status(core, response))
                            .or_else(|| {
                                row_cut_status(
                                    core,
                                    super::content::section_row_cut(
                                        section,
                                        response,
                                        core.data.source_row_limit(),
                                    ),
                                )
                            })
                    }),
                    count,
                    collapsed: is_collapsed,
                    header_selected,
                    rows,
                });
            }
            return RyeosViewVm::Sections {
                title,
                sections,
                fold_section,
            };
        }
        _ => {}
    }
    // A view may render a seat facet directly (no service fetch) — e.g. the
    // inspector showing `selection.summary`, an inline event detail written by
    // an inspect intent. The facet wins when it resolves; otherwise the view
    // falls back to its fetched `source` response.
    let facet_response = binding
        .facet
        .as_deref()
        .and_then(|facet| facet_backed_response(core, instance_key, facet));
    let response = facet_response.as_ref().or_else(|| {
        source_key
            .as_ref()
            .and_then(|key| core.data.sources.get(key))
    });
    let observation_status = if facet_response.is_some() {
        None
    } else {
        source_key
            .as_deref()
            .and_then(|key| source_status(core, key))
            .or_else(|| {
                let response = response?;
                collection_shape_status(
                    core,
                    binding
                        .primary_source()
                        .and_then(|(_, source)| source.collection.as_ref()),
                    response,
                )
                .or_else(|| envelope_coverage_status(core, response))
                .or_else(|| {
                    // A timeline is windowed by its own `older` count, not cut.
                    (binding.widget != "timeline")
                        .then(|| {
                            row_cut_status(
                                core,
                                super::content::source_row_cut(
                                    binding,
                                    response,
                                    core.data.source_row_limit(),
                                ),
                            )
                        })
                        .flatten()
                })
            })
    };
    let title = view_title(core, instance_key, view_ref).to_owned();
    if binding.widget == "text"
        && let Some(lines) = static_text_lines(binding)
    {
        return RyeosViewVm::Text {
            title,
            lines,
            position: text_position(binding),
        };
    }
    if binding.widget == "hero" {
        let Some(spec) = binding.hero.as_ref() else {
            return RyeosViewVm::Placeholder {
                title,
                message: "hero view has no hero block".to_string(),
            };
        };
        let records = response.map(|response| super::content::source_collection(binding, response));
        let record = records.as_ref().and_then(|records| records.first());
        let step = core
            .active_surface_view_sets()
            .zip(core.active_view_set())
            .and_then(|(sets, active)| step_of(sets, active));
        let position = step.as_ref().map(RyeosStepVm::position);
        let mut hero = super::hero::build_hero(
            spec,
            record,
            &binding.affordances,
            position.as_deref(),
            core.runtime.now_ms,
            crate::signature_wording::SignatureWording::shipped_ref(),
        );
        hero.view_ref = view_ref.to_string();
        return RyeosViewVm::Hero {
            title,
            source_status: observation_status,
            hero: Box::new(hero),
        };
    }
    match (binding.widget.as_str(), response) {
        // A timeline with no response yet is still a timeline: it carries the
        // loading, unresolved or failed status, so every renderer shows that
        // state in the feed's own place and the fetch can be retried.
        ("timeline", None) => RyeosViewVm::Timeline {
            title,
            source_status: Some(observation_status.unwrap_or_else(|| RyeosSourceStatusVm {
                state: "loading".into(),
                message: "Waiting for source".into(),
                stale: false,
            })),
            provenance: Some(view_ref.to_string()),
            affordance_hints: affordance_hints(binding),
            entries: Vec::new(),
            lane: None,
            dock: Vec::new(),
            thread_id: None,
            entry_ids: Vec::new(),
            entry_roles: Vec::new(),
            entry_cursors: Vec::new(),
            entry_arrived_at_ms: Vec::new(),
            entry_indents: Vec::new(),
            selected: None,
            fold_section: None,
            entry_expandable: Vec::new(),
            entry_expanded: Vec::new(),
            entry_details: Vec::new(),
        },
        (_, None)
            if observation_status
                .as_ref()
                .is_some_and(|status| status.state == "unresolved" || status.state == "failed") =>
        {
            let status = observation_status.expect("status checked");
            RyeosViewVm::Placeholder {
                title,
                message: format!("{}: {}", status.state, status.message),
            }
        }
        (_, None) => RyeosViewVm::Placeholder {
            title,
            message: match primary_source {
                Some((_, source)) => format!("loading {} …", source.item_ref),
                // An input line (a text view with no source and no lines of
                // its own) keeps its body text as it was.
                None if binding.widget == "text" => "loading (no source) …".to_string(),
                // Nothing is being fetched: the view reads a selection that
                // is not made yet, or the session admitted none of its
                // sources (one that needs a project, in a session without
                // one). That is unresolved, not loading.
                None => format!("unresolved: {UNRESOLVED_MESSAGE}"),
            },
        },
        ("rows", Some(response)) => {
            let activate_affordance = activate_affordance(binding);
            let expand_fields = super::content::expand_fields(binding);
            let (records, _) = super::content::source_collection_limited(
                binding,
                response,
                core.data.source_row_limit(),
            );
            let total_rows = records.len();
            let (start, end) = row_render_window(total_rows, cursor);
            let selected_index = clamped_row_cursor(total_rows, cursor);
            let rows = records[start..end]
                .iter()
                .enumerate()
                .map(|(offset, raw)| {
                    let index = start + offset;
                    let record = super::content::project_record_for_binding(binding, raw);
                    let key =
                        super::model::projected_row_key(&record.raw, index, &binding.projections);
                    let expanded = expanded_rows.is_some_and(|set| set.contains(&key));
                    let detail = if expanded {
                        detail_vm(&record.raw, &expand_fields)
                    } else {
                        Default::default()
                    };
                    RyeosRowVm {
                        id: format!("{view_ref}#{key}"),
                        cursor: index,
                        glyph: binding
                            .projections
                            .get("glyph")
                            .and_then(Value::as_str)
                            .and_then(|path| super::content::field_text(raw, path)),
                        primary: record.primary,
                        secondary: binding
                            .projections
                            .get("secondary")
                            .and_then(serde_json::Value::as_str)
                            .and_then(|path| super::content::field_text(raw, path)),
                        meta: record.meta,
                        kind: None,
                        intent: activate_affordance.as_ref().and_then(|affordance_id| {
                            let affordance = binding.affordances.iter().find(|item| {
                                item.get("id").and_then(serde_json::Value::as_str)
                                    == Some(affordance_id)
                            })?;
                            super::content::affordance_eligibility(affordance, &record.raw)
                                .enabled
                                .then(|| RyeosUiIntent::InvokeAffordance {
                                    instance_key: instance_key.clone(),
                                    view_ref: view_ref.to_string(),
                                    affordance_id: affordance_id.clone(),
                                    record: record.raw.clone(),
                                })
                        }),
                        tone: tone_from_name(record.tone.as_deref()),
                        selected: selected_index == Some(index),
                        expandable: !expand_fields.is_empty(),
                        expanded,
                        detail,
                        launch: None,
                        changed_at_ms: changed_rows
                            .and_then(|rows| rows.get(&key))
                            .map(|flash| flash.at_ms),
                        changed_tone: changed_rows
                            .and_then(|rows| rows.get(&key))
                            .and_then(|flash| flash.tone.as_deref())
                            .map(|tone| tone_from_name(Some(tone))),
                    }
                })
                .collect();
            RyeosViewVm::Rows {
                title,
                source_status: observation_status,
                columns: Vec::new(),
                total_rows,
                provenance: Some(view_ref.to_string()),
                affordance_hints: affordance_hints(binding),
                rows,
            }
        }
        ("timeline", Some(response)) => {
            let cached = source_key
                .as_ref()
                .and_then(|key| core.data.timeline_sources.get(key));
            let built;
            let layout = match cached {
                Some(cache) => &cache.layout,
                None => {
                    built = super::timeline::timeline_layout_for(
                        binding,
                        response,
                        instance_key,
                        view_ref,
                    );
                    &built
                }
            };
            // Apply the operator's folds, then project over the VISIBLE list so
            // the cursor, scroll, and point all address what's actually shown.
            let empty = std::collections::BTreeMap::new();
            let windowed = super::timeline::fold_timeline_window(
                layout,
                super::timeline::live_delta_entry(core),
                timeline_folds.unwrap_or(&empty),
                cursor.unwrap_or(0),
                TIMELINE_RENDER_WINDOW,
            );
            let folded = windowed.folded;
            let selected = windowed.selected;
            let entry_cursors = windowed.cursors;
            let arrival_by_key: std::collections::HashMap<&str, Option<u64>> = cached
                .map(|cache| {
                    cache
                        .layout
                        .sources
                        .iter()
                        .zip(cache.arrivals.iter())
                        .filter_map(|(source, arrived)| {
                            Some((source.as_ref()?.key.as_str(), *arrived))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let entry_arrived_at_ms = folded
                .sources
                .iter()
                .map(|source| {
                    source.as_ref().and_then(|source| {
                        arrival_by_key.get(source.key.as_str()).copied().flatten()
                    })
                })
                .collect();
            let entry_ids = folded
                .entries
                .iter()
                .zip(folded.sources.iter())
                .zip(folded.sections.iter())
                .map(|((entry, source), section)| {
                    source.as_ref().map_or_else(
                        || {
                            let semantic = serde_json::to_vec(&(entry, section))
                                .expect("timeline presentation identity is serializable");
                            format!("timeline-entry:{:x}", Sha256::digest(semantic))
                        },
                        |source| format!("timeline-entry:{}", source.key),
                    )
                })
                .collect();
            // The foldable section under the point — what a fold key toggles.
            let fold_section = selected.and_then(|i| {
                let section = folded.sections.get(i).copied()?;
                folded.collapsible.contains(&section).then_some(section)
            });
            let expand_fields = super::content::expand_fields(binding);
            // Messages and prose never fold: they have no detail to open.
            let entry_expandable: Vec<bool> = folded
                .sources
                .iter()
                .map(|source| {
                    source.as_ref().is_some_and(|source| {
                        !expand_fields.is_empty()
                            && !matches!(
                                super::timeline::item_role(&source.raw).as_str(),
                                "message" | "prose"
                            )
                    })
                })
                .collect();
            let entry_expanded: Vec<bool> = folded
                .sources
                .iter()
                .map(|source| {
                    source.as_ref().is_some_and(|source| {
                        expanded_rows.is_some_and(|set| set.contains(&source.key))
                    })
                })
                .collect();
            let entry_details: Vec<Vec<RyeosRowDetailVm>> =
                if entry_expanded.iter().any(|expanded| *expanded) {
                    folded
                        .sources
                        .iter()
                        .zip(entry_expanded.iter())
                        .map(|(source, expanded)| {
                            if !*expanded {
                                Vec::new()
                            } else {
                                source
                                    .as_ref()
                                    .map(|source| detail_vm(&source.raw, &expand_fields))
                                    .unwrap_or_default()
                            }
                        })
                        .collect()
                } else {
                    Vec::new()
                };
            // A fetched chain with nothing in it is its own state, distinct
            // from loading (no response yet) and failed (the fetch erred).
            let source_status = observation_status.or_else(|| {
                folded.entries.is_empty().then(|| RyeosSourceStatusVm {
                    state: "empty".into(),
                    message: "No activity yet".into(),
                    stale: false,
                })
            });
            let entry_roles = folded
                .sources
                .iter()
                .map(|source| {
                    source.as_ref().map_or_else(
                        || "status".to_string(),
                        |source| super::timeline::item_role(&source.raw),
                    )
                })
                .collect();
            let window_items = super::content::source_collection(binding, response);
            RyeosViewVm::Timeline {
                title,
                source_status,
                provenance: Some(view_ref.to_string()),
                affordance_hints: affordance_hints(binding),
                entries: folded.entries,
                lane: super::timeline::timeline_lane(response, &window_items),
                dock: super::timeline::pending_asks(
                    binding,
                    response,
                    &window_items,
                    instance_key,
                    view_ref,
                ),
                thread_id: response
                    .get("chain_root_id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| !id.is_empty())
                    .map(str::to_string),
                entry_ids,
                entry_roles,
                entry_cursors,
                entry_arrived_at_ms,
                entry_indents: folded.indents,
                selected,
                fold_section,
                entry_expandable,
                entry_expanded,
                entry_details,
            }
        }
        ("table", Some(response)) => {
            // The typed list surface: columns + per-column field projections,
            // declared by the binding (the engine knows only the `table`
            // widget). Row activation is the same explicit `selection.activate`
            // affordance the rows widget uses.
            let activate_affordance = activate_affordance(binding);
            let columns = super::content::table_columns(binding);
            let expand_fields = super::content::expand_fields(binding);
            let column_labels = columns.iter().map(|col| col.label.clone()).collect();
            let column_roles = columns.iter().map(|col| col.role).collect();
            let (records, _) = super::content::source_collection_limited(
                binding,
                response,
                core.data.source_row_limit(),
            );
            let column_priorities: Vec<Option<u8>> =
                columns.iter().map(|col| col.priority).collect();
            let column_priorities = if column_priorities.iter().any(Option::is_some) {
                column_priorities
            } else {
                Vec::new()
            };
            let empty_tree_folds = std::collections::BTreeSet::new();
            let visible_rows = super::content::table_hierarchy_rows(
                binding,
                &records,
                collapsed_tree_rows.unwrap_or(&empty_tree_folds),
            )
            .map(|rows| {
                rows.into_iter()
                    .map(|row| (row.source_index, Some(row)))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_else(|| (0..records.len()).map(|index| (index, None)).collect());
            let total_rows = visible_rows.len();
            let (start, end) = row_render_window(total_rows, cursor);
            let selected_index = clamped_row_cursor(total_rows, cursor);
            let rows = visible_rows[start..end]
                .iter()
                .enumerate()
                .map(|(offset, (source_index, hierarchy))| {
                    let index = start + offset;
                    let raw = &records[*source_index];
                    let record = super::content::project_table_record(
                        binding,
                        raw,
                        &columns,
                        core.runtime.now_ms,
                    );
                    let key = hierarchy
                        .as_ref()
                        .map(|tree| tree.key.clone())
                        .unwrap_or_else(|| {
                            super::model::projected_row_key(
                                &record.raw,
                                *source_index,
                                &binding.projections,
                            )
                        });
                    let expanded = expanded_rows.is_some_and(|set| set.contains(&key));
                    let detail = if expanded {
                        detail_vm(&record.raw, &expand_fields)
                    } else {
                        Default::default()
                    };
                    RyeosTableRowVm {
                        id: format!("{view_ref}#{key}"),
                        cursor: index,
                        cells: record.cells,
                        hierarchy: hierarchy.as_ref().map(|tree| RyeosTableHierarchyVm {
                            ancestor_continues: tree.ancestor_continues.clone(),
                            is_last: tree.is_last,
                            has_children: tree.has_children,
                            collapsed: tree.collapsed,
                        }),
                        cell_tones: if record.cell_tones.iter().all(Option::is_none) {
                            Vec::new()
                        } else {
                            record
                                .cell_tones
                                .iter()
                                .map(|tone| tone.as_deref().map(|t| tone_from_name(Some(t))))
                                .collect()
                        },
                        tone: tone_from_name(record.tone.as_deref()),
                        intent: activate_affordance.as_ref().and_then(|affordance_id| {
                            let affordance = binding.affordances.iter().find(|item| {
                                item.get("id").and_then(serde_json::Value::as_str)
                                    == Some(affordance_id)
                            })?;
                            super::content::affordance_eligibility(affordance, &record.raw)
                                .enabled
                                .then(|| RyeosUiIntent::InvokeAffordance {
                                    instance_key: instance_key.clone(),
                                    view_ref: view_ref.to_string(),
                                    affordance_id: affordance_id.clone(),
                                    record: record.raw.clone(),
                                })
                        }),
                        selected: selected_index == Some(index),
                        expandable: !expand_fields.is_empty(),
                        expanded,
                        detail,
                        changed_at_ms: changed_rows
                            .and_then(|rows| rows.get(&key))
                            .map(|flash| flash.at_ms),
                        changed_tone: changed_rows
                            .and_then(|rows| rows.get(&key))
                            .and_then(|flash| flash.tone.as_deref())
                            .map(|tone| tone_from_name(Some(tone))),
                        raw: record.raw,
                    }
                })
                .collect();
            RyeosViewVm::Table {
                title,
                source_status: observation_status,
                columns: column_labels,
                column_roles,
                column_priorities,
                total_rows,
                page: envelope_page(response),
                coverage: table_source_coverage(
                    binding,
                    response,
                    core.data.coverage_wording.as_ref(),
                ),
                empty: table_empty_words(binding, total_rows, core.data.coverage_wording.as_ref()),
                provenance: Some(view_ref.to_string()),
                affordance_hints: affordance_hints(binding),
                rows,
            }
        }
        ("key_value" | "text", Some(response)) => {
            let mut rows: Vec<RyeosRowVm> = super::content::project_detail(binding, response)
                .into_iter()
                .enumerate()
                .map(|(index, (key, value))| RyeosRowVm {
                    id: format!("{view_ref}#{key}"),
                    cursor: index,
                    glyph: None,
                    primary: format!("{key}: {value}"),
                    secondary: None,
                    meta: None,
                    kind: (binding.widget == "key_value").then(|| "detail".to_string()),
                    intent: None,
                    tone: RyeosTone::Neutral,
                    selected: cursor == Some(index),
                    expandable: false,
                    expanded: false,
                    detail: if binding.widget == "key_value" {
                        vec![RyeosRowDetailVm {
                            field: key,
                            value,
                            tone: None,
                        }]
                    } else {
                        Vec::new()
                    },
                    launch: None,
                    changed_at_ms: None,
                    changed_tone: None,
                })
                .collect();
            let notice_start = rows.len();
            rows.extend(status_notice_rows(core, view_ref, notice_start, cursor));
            RyeosViewVm::Rows {
                title,
                source_status: observation_status,
                columns: Vec::new(),
                total_rows: rows.len(),
                provenance: Some(view_ref.to_string()),
                affordance_hints: affordance_hints(binding),
                rows,
            }
        }
        ("document", Some(response)) => {
            let projection = |name: &str| {
                binding
                    .projections
                    .get(name)
                    .and_then(serde_json::Value::as_str)
                    .and_then(|path| super::content::field_path(response, path))
            };
            let Some(path) = projection("path").and_then(serde_json::Value::as_str) else {
                return RyeosViewVm::Placeholder {
                    title,
                    message: "document view has no projected path".to_string(),
                };
            };
            let Some(content) = projection("content").and_then(serde_json::Value::as_str) else {
                return RyeosViewVm::Placeholder {
                    title,
                    message: "document view has no projected content".to_string(),
                };
            };
            RyeosViewVm::Document {
                title,
                source_status: observation_status,
                path: path.to_string(),
                content: content.to_string(),
                truncated: projection("truncated")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                provenance: view_ref.to_string(),
            }
        }
        (other, Some(_)) => RyeosViewVm::Placeholder {
            title,
            // Degradation: an unknown widget never crashes a renderer.
            message: format!("widget `{other}` is not supported by this renderer"),
        },
    }
}

fn field_local_state<'a>(
    core: &'a RyeosCore,
    instance_key: &RyeosViewInstanceKey,
) -> Option<&'a crate::view_set::FieldLocalState> {
    let local = core.mounted_local_state(instance_key);
    match local {
        Some(ViewLocalState::Field(local)) => Some(local),
        _ => None,
    }
}

fn project_field_vm(
    core: &RyeosCore,
    instance_key: &RyeosViewInstanceKey,
    view_ref: &str,
    binding: &super::content::ViewBinding,
) -> super::field::RyeosFieldVm {
    let sources = binding
        .sources
        .iter()
        .map(|(channel, source)| {
            let key =
                super::source_key::RyeosSourceInstanceKey::named(instance_key.clone(), channel)
                    .encode();
            let refreshing = core
                .data
                .source_epoch
                .get(&key)
                .zip(core.data.source_stored_epoch.get(&key))
                .is_some_and(|(requested, stored)| requested > stored);
            super::field::FieldSourceInput {
                channel,
                source_ref: &source.item_ref,
                subject_fingerprint: core
                    .data
                    .source_subject_fingerprint
                    .get(&key)
                    .map(String::as_str),
                response: core.data.sources.get(&key),
                parsed: core.data.field_sources.get(&key),
                error: core
                    .data
                    .source_errors
                    .get(&key)
                    .map(|error| error.message.as_str()),
                unresolved: core
                    .data
                    .source_unresolved
                    .get(&key)
                    .copied()
                    .unwrap_or(false),
                refreshing,
            }
        })
        .collect::<Vec<_>>();
    let local = field_local_state(core, instance_key);
    let title = binding
        .title
        .as_deref()
        .or(binding.name.as_deref())
        .unwrap_or_else(|| view_ref.rsplit('/').next().unwrap_or(view_ref));
    let field_id = format!("{}@{}", view_ref, instance_key);
    let fingerprint =
        super::field::field_projection_fingerprint(&field_id, title, view_ref, binding, &sources);
    let cached = core
        .data
        .field_projections
        .borrow()
        .get(instance_key)
        .filter(|entry| entry.fingerprint == fingerprint)
        .map(|entry| entry.base.clone());
    let base = cached.unwrap_or_else(|| {
        let base = super::field::project_field_for_instance(
            &field_id,
            title,
            view_ref,
            binding,
            &sources,
            None,
            instance_key,
        );
        core.data.field_projections.borrow_mut().insert(
            instance_key.clone(),
            super::field::FieldProjectionCacheEntry {
                fingerprint,
                base: base.clone(),
            },
        );
        base
    });
    super::field::apply_field_local_state(base, local)
}

pub(crate) fn field_vm_for_instance(
    core: &RyeosCore,
    instance_key: &RyeosViewInstanceKey,
) -> Option<(String, super::field::RyeosFieldVm)> {
    let view_ref = core.mounted_view_ref(instance_key)?.to_owned();
    let binding = core.binding_for_instance(instance_key, &view_ref)?;
    (binding.widget == "field").then(|| {
        (
            view_ref.clone(),
            project_field_vm(core, instance_key, &view_ref, binding),
        )
    })
}

/// Project the exact currently mounted view instance. Pointer
/// reducers use this to validate semantic item identity against current Rust
/// state rather than trusting a browser frame's position or intent payload.
pub(crate) fn view_vm_for_instance(
    core: &RyeosCore,
    instance_key: &RyeosViewInstanceKey,
) -> Option<RyeosViewVm> {
    let mount = core.presentation.as_ref()?.mount(instance_key)?;
    if !mount.visible() {
        return None;
    }
    match mount {
        super::presentation_state::MountRef::SurfaceTile { tile_id, tile, .. } => {
            Some(bound_view_vm(core, tile_id, &tile.view.view_ref))
        }
        _ => Some(bound_view_vm_keyed(
            core,
            instance_key,
            mounted_selected_state(core, instance_key),
            mount.view_ref(),
        )),
    }
}

pub(crate) fn view_section(
    core: &RyeosCore,
    instance_key: &RyeosViewInstanceKey,
    section_id: &str,
) -> Option<(usize, usize, bool)> {
    let RyeosViewVm::Sections { sections, .. } = view_vm_for_instance(core, instance_key)? else {
        return None;
    };
    sections
        .into_iter()
        .enumerate()
        .find(|(_, section)| section.id == section_id)
        .map(|(index, section)| (index, section.cursor, section.collapsed))
}

fn section_identity(view_ref: &str, section: &super::content::SectionBinding) -> String {
    let semantic = serde_json::to_vec(&(
        view_ref,
        &section.title,
        &section.source_channel,
        &section.collection,
        &section.projection,
        &section.activate,
    ))
    .expect("section identity is serializable");
    format!("view-section:{:x}", Sha256::digest(semantic))
}

/// Resolve one semantic pointer target to its current cursor coordinate and
/// current intent. Only the reducer calls this; clients never carry intents
/// across frames for activation.
pub(crate) fn view_pointer_item(
    core: &RyeosCore,
    instance_key: &RyeosViewInstanceKey,
    item_id: &str,
) -> Option<(usize, Option<RyeosUiIntent>)> {
    match view_vm_for_instance(core, instance_key)? {
        RyeosViewVm::Rows { rows, .. } => rows
            .into_iter()
            .find(|row| row.id == item_id)
            .map(|row| (row.cursor, row.intent)),
        RyeosViewVm::Table { rows, .. } => rows
            .into_iter()
            .find(|row| row.id == item_id)
            .map(|row| (row.cursor, row.intent)),
        RyeosViewVm::Sections { sections, .. } => sections
            .into_iter()
            .flat_map(|section| section.rows)
            .find(|row| row.id == item_id)
            .map(|row| (row.cursor, row.intent)),
        RyeosViewVm::Timeline {
            entries,
            entry_ids,
            entry_cursors,
            ..
        } => entry_ids
            .into_iter()
            .position(|id| id == item_id)
            .and_then(|index| {
                let cursor = *entry_cursors.get(index)?;
                let intent = match entries.get(index) {
                    Some(RyeosTimelineEntryVm::Line { intent, .. }) => intent.clone(),
                    _ => None,
                };
                Some((cursor, intent))
            }),
        _ => None,
    }
}

/// Resolve an expandable semantic pointer target to its current cursor and
/// disclosure state. Non-expandable replacements fail closed even when they
/// reuse an old item id.
pub(crate) fn view_pointer_expansion(
    core: &RyeosCore,
    instance_key: &RyeosViewInstanceKey,
    item_id: &str,
) -> Option<(usize, bool, String)> {
    match view_vm_for_instance(core, instance_key)? {
        RyeosViewVm::Rows { rows, .. } => rows
            .into_iter()
            .find(|row| row.id == item_id && row.expandable)
            .and_then(|row| {
                let key = row.id.rsplit_once('#')?.1.to_owned();
                Some((row.cursor, row.expanded, key))
            }),
        RyeosViewVm::Table { rows, .. } => rows
            .into_iter()
            .find(|row| row.id == item_id && row.expandable)
            .and_then(|row| {
                let key = row.id.rsplit_once('#')?.1.to_owned();
                Some((row.cursor, row.expanded, key))
            }),
        RyeosViewVm::Sections { sections, .. } => sections
            .into_iter()
            .flat_map(|section| section.rows)
            .find(|row| row.id == item_id && row.expandable)
            .and_then(|row| {
                let key = row.id.rsplit_once('#')?.1.to_owned();
                Some((row.cursor, row.expanded, key))
            }),
        RyeosViewVm::Timeline {
            entry_ids,
            entry_cursors,
            entry_expandable,
            entry_expanded,
            ..
        } => entry_ids
            .iter()
            .position(|id| id == item_id)
            .filter(|index| entry_expandable.get(*index).copied().unwrap_or(false))
            .and_then(|index| {
                Some((
                    *entry_cursors.get(index)?,
                    entry_expanded.get(index).copied().unwrap_or(false),
                    entry_ids
                        .get(index)?
                        .strip_prefix("timeline-entry:")?
                        .to_owned(),
                ))
            }),
        _ => None,
    }
}

/// Resolve a branch in the exact visible mount. Leaves, replaced bindings,
/// removed rows, and hidden descendants cannot acquire a fold from stale UI.
pub(crate) fn view_pointer_tree_fold(
    core: &RyeosCore,
    instance_key: &RyeosViewInstanceKey,
    item_id: &str,
) -> Option<(usize, bool, String)> {
    let view_ref = core.mounted_view_ref(instance_key)?;
    let prefix = format!("{view_ref}#");
    let RyeosViewVm::Table { rows, .. } = view_vm_for_instance(core, instance_key)? else {
        return None;
    };
    let row = rows.into_iter().find(|row| row.id == item_id)?;
    let hierarchy = row.hierarchy.as_ref()?;
    if !hierarchy.has_children {
        return None;
    }
    let key = row.id.strip_prefix(&prefix)?;
    let binding = core.binding_for_instance(instance_key, view_ref)?;
    let tree = super::content::table_hierarchy(binding)?;
    let (channel, _) = binding.primary_source()?;
    let source =
        super::source_key::RyeosSourceInstanceKey::named(instance_key.clone(), channel).encode();
    let (records, _) = super::content::source_collection_limited(
        binding,
        core.data.sources.get(&source)?,
        core.data.source_row_limit(),
    );
    // Rendering may provide a positional fallback for malformed source rows;
    // that fallback cannot establish a stable identity for a delayed event.
    if records
        .iter()
        .filter(|record| super::content::field_text(record, &tree.id).as_deref() == Some(key))
        .count()
        != 1
    {
        return None;
    }
    Some((row.cursor, hierarchy.collapsed, key.to_owned()))
}

/// The affordance a row's activation invokes, shared by the rows and table
/// widgets. Activation is explicit — the view names it via `selection.activate`
/// (no implicit "first affordance") — and the named affordance must be
/// supplied by the `record` producer (binding-time validation) or activation is
/// unbound (`None`).
pub(crate) fn activate_affordance(binding: &super::content::ViewBinding) -> Option<String> {
    binding
        .selection
        .as_ref()
        .and_then(|selection| selection.activate.clone())
        .filter(|affordance_id| {
            binding
                .affordances
                .iter()
                .find(|a| a.get("id").and_then(|v| v.as_str()) == Some(affordance_id))
                .is_some_and(|affordance| {
                    super::content::validate_affordance_placeholders(
                        affordance,
                        super::content::Producer::Selection,
                    )
                    .is_ok()
                })
        })
}

fn status_notice_rows(
    core: &RyeosCore,
    view_ref: &str,
    start_index: usize,
    cursor: Option<usize>,
) -> Vec<RyeosRowVm> {
    if !is_status_view_ref(view_ref) {
        return Vec::new();
    }
    core.ui
        .notices
        .iter()
        .rev()
        .take(4)
        .enumerate()
        .map(|(offset, notice)| RyeosRowVm {
            glyph: None,
            id: format!("{view_ref}#{}", notice.id),
            cursor: start_index + offset,
            primary: notice.message.clone(),
            secondary: None,
            meta: Some("notice".to_string()),
            kind: None,
            intent: None,
            tone: notice.tone,
            selected: cursor == Some(start_index + offset),
            expandable: false,
            expanded: false,
            detail: Vec::new(),
            launch: None,
            changed_at_ms: None,
            changed_tone: None,
        })
        .collect()
}

fn is_status_view_ref(view_ref: &str) -> bool {
    matches!(
        view_ref.strip_prefix("view:").unwrap_or(view_ref),
        "ryeos/node/status" | "ryeos/ui/status"
    )
}

fn row_render_window(total: usize, cursor: Option<usize>) -> (usize, usize) {
    const ROW_WINDOW: usize = 96;
    if total <= ROW_WINDOW {
        return (0, total);
    }
    let cursor = clamped_row_cursor(total, cursor).unwrap_or(0);
    let start = cursor
        .saturating_sub(ROW_WINDOW / 2)
        .min(total.saturating_sub(ROW_WINDOW));
    (start, start + ROW_WINDOW)
}

const TIMELINE_RENDER_WINDOW: usize = 192;

fn clamped_row_cursor(total: usize, cursor: Option<usize>) -> Option<usize> {
    (total > 0).then(|| cursor.unwrap_or(0).min(total - 1))
}

fn affordance_hints(binding: &super::content::ViewBinding) -> Vec<String> {
    binding
        .affordances
        .iter()
        .filter_map(|affordance| {
            affordance
                .get("label")
                .and_then(serde_json::Value::as_str)
                .or_else(|| affordance.get("id").and_then(serde_json::Value::as_str))
        })
        .map(str::to_string)
        .collect()
}

pub(crate) fn tone_from_name(name: Option<&str>) -> RyeosTone {
    match name {
        Some("accent") => RyeosTone::Accent,
        Some("good") => RyeosTone::Good,
        Some("warn") => RyeosTone::Warn,
        Some("danger") => RyeosTone::Danger,
        _ => RyeosTone::Neutral,
    }
}

fn detail_vm(record: &serde_json::Value, fields: &[String]) -> Vec<RyeosRowDetailVm> {
    super::content::expanded_detail(record, fields)
        .into_iter()
        .map(|(field, value)| RyeosRowDetailVm {
            field,
            value,
            tone: None,
        })
        .collect()
}

/// Project a view instance's input buffer into the prompt VM. The target
/// strip is `target_label` if authored, else derived from the bound submit
/// target (the seat route for `submit: route`; the affordance's invoke
/// target for `submit: <affordance>`).
fn input_vm(
    core: &RyeosCore,
    key: &super::model::InputBufferKey,
    view_ref: &str,
    input: &super::content::InputBlock,
) -> Option<RyeosInputVm> {
    let address = core.input_address_for(key.clone())?;
    let buffer = core.input_buffers.get(&key.storage_key());
    let text = buffer.map(|b| b.text.clone()).unwrap_or_default();
    let cursor = buffer.map(|b| b.cursor).unwrap_or(0);
    let focused = core
        .focused_input_instance()
        .as_ref()
        .is_some_and(|(focused_key, _)| focused_key.storage_key() == key.storage_key());

    let route = core.input_route_for(key);
    let route_label = input
        .target_label
        .clone()
        .map(|label| format!("→ {label}"))
        .unwrap_or_else(|| {
            derived_target_label(core, &key.view_instance_key, view_ref, input, &route)
        });

    // Completion suggestions: an inline @-mention hint when the cursor is in
    // one, else the input's `/` command grammar.
    let completion = input_completion(core, key, input, &text, cursor);
    let live_filter = input.is_live_filter();
    // Cyclable live filters name their active field in the prompt and hint.
    let feeds = input.feeds.as_ref();
    let filter_field = buffer.map(|b| b.filter_field).unwrap_or(0);
    let cyclable = feeds.is_some_and(|f| f.field_count() > 1);
    let hint = completion.first().cloned().unwrap_or_else(|| {
        if live_filter && cyclable {
            "Tab: field · type to filter · Enter opens".to_string()
        } else if live_filter {
            "type to filter · ↑↓ select · Enter opens".to_string()
        } else {
            "Shift+Enter submit · / for commands · @ for refs".to_string()
        }
    });
    // A cyclable filter's prompt names the active field ("filter by source…");
    // otherwise the authored placeholder, else a generic prompt.
    let placeholder = feeds
        .and_then(|f| f.active_label(filter_field))
        .map(|label| format!("filter by {label}…"))
        .or_else(|| input.placeholder.clone())
        .unwrap_or_else(|| "type RyeOS input…".to_string());

    let has_route_target =
        input.submits_to_route() && (text.starts_with('/') || route.has_target());
    let has_affordance_target = input.submit_affordance().is_some();
    Some(RyeosInputVm {
        address,
        focused,
        cursor,
        route_label,
        placeholder,
        hint,
        submit_enabled: !text.trim().is_empty() && (has_route_target || has_affordance_target),
        completion,
        live_filter,
        text,
        usage: timeline_usage(core, &key.view_instance_key, view_ref),
    })
}

/// The usage line of the timeline an input belongs to: its source response's
/// summary, when the view is a timeline that has one.
fn timeline_usage(
    core: &RyeosCore,
    instance: &RyeosViewInstanceKey,
    view_ref: &str,
) -> Option<String> {
    let binding = core.binding_for_instance(instance, view_ref)?;
    if binding.widget != "timeline" {
        return None;
    }
    let channel = binding.primary_source()?.0;
    let source_key =
        super::source_key::RyeosSourceInstanceKey::named(instance.clone(), channel).encode();
    super::timeline::usage_text(core.data.sources.get(&source_key)?)
}

/// Derive the target strip when the author gives no `target_label`.
fn derived_target_label(
    core: &RyeosCore,
    instance: &RyeosViewInstanceKey,
    view_ref: &str,
    input: &super::content::InputBlock,
    route: &super::seat::InputRoute,
) -> String {
    if input.local_filter {
        return "Filter presentation actions".to_string();
    }
    if let Some(affordance_id) = input.submit_affordance() {
        // Derive from the bound affordance's invoke target.
        if let Some(target) = core
            .binding_for_instance(instance, view_ref)
            .and_then(|binding| affordance_invoke_target(binding, affordance_id))
        {
            return format!("→ {target}");
        }
        return format!("→ {affordance_id}");
    }
    // `submit: route` — render the seat route truthfully (the target the
    // next submit lands on). "continuing" only when the input declares
    // conversation targeting AND the targeted thread actually accepts OPERATOR
    // follow-up per the substrate (`execution.supports_operator_followup` from
    // the fetched projections — distrust only an explicit `false`, so a
    // just-launched thread not yet in the list still reads as continuing). A
    // route with a stray `thread` on a non-targeting or machine-only thread
    // (e.g. graph) is not a conversation. No keybinding copy here; an author
    // overrides the whole strip via `target_label`.
    match (&route.invoke, &route.thread) {
        (None, _) => "no target".to_string(),
        (Some(_), Some(thread))
            if input.target.is_some()
                && core.thread_supports_operator_followup(thread) != Some(false) =>
        {
            format!("→ continuing {thread}")
        }
        (Some(InvokeTemplate::Service { .. }), _) => "→ new conversation".to_string(),
        (Some(InvokeTemplate::Command { tokens }), _) => format!("→ /{} (new)", tokens.join(" ")),
        (Some(InvokeTemplate::UiFacet { key }), _) => format!("→ {key}"),
    }
}

fn affordance_invoke_target(
    binding: &super::content::ViewBinding,
    affordance_id: &str,
) -> Option<String> {
    let affordance = binding
        .affordances
        .iter()
        .find(|a| a.get("id").and_then(|v| v.as_str()) == Some(affordance_id))?;
    let invoke = affordance.get("invoke")?;
    match invoke.get("plane").and_then(serde_json::Value::as_str)? {
        "rye" => invoke
            .get("ref")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                invoke
                    .get("tokens")
                    .and_then(serde_json::Value::as_array)
                    .map(|tokens| {
                        format!(
                            "/{}",
                            tokens
                                .iter()
                                .filter_map(serde_json::Value::as_str)
                                .collect::<Vec<_>>()
                                .join(" ")
                        )
                    })
            }),
        "ui" => invoke
            .get("facet")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string),
        _ => None,
    }
}

/// Completion suggestions from the input's `completion` source. For the
/// `service:commands/list` grammar this is slash-mode next-token
/// candidates; pure projection over open JSON.
fn input_completion(
    core: &RyeosCore,
    key: &super::model::InputBufferKey,
    input: &super::content::InputBlock,
    text: &str,
    cursor: usize,
) -> Vec<String> {
    // Inline @-mention: when the cursor is in an @-token, the hint lists
    // matching refs from the declared mentions source.
    if let Some(mentions) = input.mentions.as_ref()
        && super::tokenize::active_mention(text, cursor).is_some()
    {
        let records = core
            .data
            .sources
            .get(
                &super::source_key::RyeosSourceInstanceKey::mention(
                    key.view_instance_key.clone(),
                    &key.input_id,
                )
                .encode(),
            )
            .map(|response| super::content::project_mentions(mentions, response))
            .unwrap_or_default();
        return super::tokenize::mention_hint(&records, text, cursor)
            .into_iter()
            .collect();
    }
    let Some(completion) = input.completion.as_ref() else {
        return Vec::new();
    };
    // The completion grammar is fetched through the generic keyed source path
    // (identical to mentions), keyed per (view_ref, input.id).
    let Some(response) = core.data.sources.get(
        &super::source_key::RyeosSourceInstanceKey::completion(
            key.view_instance_key.clone(),
            &key.input_id,
        )
        .encode(),
    ) else {
        return Vec::new();
    };
    let records = super::content::completion_records(completion, response);
    super::tokenize::slash_completion_hint(records, text)
        .into_iter()
        .collect()
}

fn layout_node_vm(node: &LayoutTree, core: &RyeosCore) -> RyeosLayoutNodeVm {
    let Some(view_set) = core.active_view_set() else {
        unreachable!("layout projection requires an actual active view set");
    };
    match node {
        LayoutTree::Group {
            group_id,
            label,
            tabs,
            active: tile_id,
        } => {
            let view = view_set
                .tiles
                .get(tile_id)
                .map(|tile| view_vm(core, *tile_id, tile))
                .unwrap_or_else(|| RyeosViewVm::Placeholder {
                    title: "Missing view".to_string(),
                    message: format!("Tile {} is not present in the view set.", tile_id.0),
                });
            let title = view_set
                .tiles
                .get(tile_id)
                .map(|tile| tile_title(core, tile))
                .unwrap_or_else(|| "Missing".to_string());
            let input = view_set
                .tiles
                .get(tile_id)
                .and_then(|tile| instance_input_vm(core, &tile.instance_key, &tile.view.view_ref));
            let chrome_hidden = view_set.tiles.get(tile_id).is_some_and(|tile| {
                view_hides_tile_chrome(core, &tile.instance_key, &tile.view.view_ref)
            });
            let background_transparent = view_set.tiles.get(tile_id).is_some_and(|tile| {
                view_has_transparent_background(core, &tile.instance_key, &tile.view.view_ref)
            });
            RyeosLayoutNodeVm::Tile {
                group_id: group_id.0.to_string(),
                group_label: label.clone(),
                tabs: tabs
                    .iter()
                    .map(|id| RyeosViewTabVm {
                        tile_id: tile_id_text(*id),
                        title: view_set
                            .tiles
                            .get(id)
                            .map(|tile| tile_title(core, tile))
                            .unwrap_or_else(|| "Missing view".to_string()),
                        active: id == tile_id,
                    })
                    .collect(),
                instance_key: view_set
                    .tiles
                    .get(tile_id)
                    .map(|tile| tile.instance_key.clone())
                    .expect("validated presentation layout names a mounted tile"),
                tile_id: tile_id_text(*tile_id),
                current: *tile_id == view_set.focused_tile,
                focused: match core.focus_target() {
                    Some(super::model::RyeosFocusTarget::ViewSetTile { tile_id: target }) => {
                        target == tile_id.0.to_string()
                    }
                    Some(super::model::RyeosFocusTarget::MountedView { instance_key }) => view_set
                        .tiles
                        .get(tile_id)
                        .is_some_and(|tile| tile.instance_key == instance_key),
                    _ => false,
                },
                maximized: view_set.maximized_tile == Some(*tile_id),
                title,
                attachment_label: view_set
                    .tiles
                    .get(tile_id)
                    .and_then(|tile| selection_attachment_label(core, &tile.instance_key)),
                supplement: view_set.tiles.get(tile_id).and_then(|tile| {
                    view_supplement(core, &tile.instance_key, &tile.view.view_ref)
                }),
                intents: tile_intents(core, *tile_id),
                view: Box::new(view),
                chrome_hidden,
                background_transparent,
                input,
                authorship: view_set.tiles.get(tile_id).and_then(|tile| {
                    core.binding_for_instance(&tile.instance_key, &tile.view.view_ref)
                        .and_then(|binding| binding.authorship.clone())
                }),
            }
        }
        LayoutTree::Split {
            axis,
            ratio,
            first,
            second,
        } => RyeosLayoutNodeVm::Split {
            axis: match axis {
                SplitAxis::Horizontal => RyeosSplitAxisVm::Horizontal,
                SplitAxis::Vertical => RyeosSplitAxisVm::Vertical,
            },
            ratio: *ratio,
            first: Box::new(layout_node_vm(first, core)),
            second: Box::new(layout_node_vm(second, core)),
        },
    }
}

fn static_text_lines(binding: &super::content::ViewBinding) -> Option<Vec<RyeosTextLineVm>> {
    let lines = binding.body.get("lines")?.as_array()?;
    let out: Vec<RyeosTextLineVm> = lines
        .iter()
        .filter_map(|line| {
            if let Some(text) = line.as_str() {
                return Some(RyeosTextLineVm {
                    text: text.to_string(),
                    tone: RyeosTone::Neutral,
                });
            }
            let text = line.get("text").and_then(serde_json::Value::as_str)?;
            Some(RyeosTextLineVm {
                text: text.to_string(),
                tone: tone_from_name(line.get("tone").and_then(serde_json::Value::as_str)),
            })
        })
        .collect();
    (!out.is_empty()).then_some(out)
}

fn view_hides_tile_chrome(
    core: &RyeosCore,
    instance: &RyeosViewInstanceKey,
    view_ref: &str,
) -> bool {
    core.binding_for_instance(instance, view_ref)
        .and_then(|binding| binding.presentation.chrome)
        .is_some_and(|chrome| matches!(chrome, super::content::ViewChromePresentation::None))
}

fn view_has_transparent_background(
    core: &RyeosCore,
    instance: &RyeosViewInstanceKey,
    view_ref: &str,
) -> bool {
    core.binding_for_instance(instance, view_ref)
        .and_then(|binding| binding.presentation.background)
        .is_some_and(|background| {
            matches!(
                background,
                super::content::ViewBackgroundPresentation::Transparent
            )
        })
}

fn text_position(binding: &super::content::ViewBinding) -> RyeosTextPositionVm {
    let pos = binding.presentation.position;
    RyeosTextPositionVm {
        x: pos.map(|p| p.x).unwrap_or(0.5).clamp(0.0, 1.0),
        y: pos.map(|p| p.y).unwrap_or(0.5).clamp(0.0, 1.0),
    }
}

fn view_vm(core: &RyeosCore, tile_id: TileId, tile: &TileState) -> RyeosViewVm {
    // Every tile is a bound view; widgets dispatch by `widget` inside
    // `bound_view_vm`.
    bound_view_vm(core, tile_id, &tile.view.view_ref)
}

/// The switcher chip for one Surface: the declared mark, whether the Surface
/// is project-authored (the daemon's authorship marker), and the node key
/// fingerprint when the mark is Key and the fingerprint is known.
fn surface_chip_vm(
    spec: Option<&crate::surface::SurfaceSpec>,
    node_fingerprint: Option<&str>,
) -> RyeosSurfaceChipVm {
    use crate::surface::SurfaceChipMarkSpec;
    let mark = match spec.map(|spec| spec.chip.mark).unwrap_or_default() {
        SurfaceChipMarkSpec::Grid => RyeosChipMarkVm::Grid,
        SurfaceChipMarkSpec::Key => RyeosChipMarkVm::Key,
        // No client draws the picture mark yet; until one does it shows as
        // the Surface's initial.
        SurfaceChipMarkSpec::Initial | SurfaceChipMarkSpec::Picture => RyeosChipMarkVm::Initial,
    };
    RyeosSurfaceChipVm {
        mark,
        authored_in_project: spec.is_some_and(|spec| spec.authorship.is_some()),
        fingerprint: (mark == RyeosChipMarkVm::Key)
            .then_some(node_fingerprint)
            .flatten()
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
    }
}

/// The needs-you and running counts for one Surface, as the daemon counted
/// them: the entry for the Surface's project when it has one, the totals when
/// it has none. None when the attention queue is not available; a project the
/// daemon lists nothing for has nothing raised, so zero.
fn surface_attention_counts(
    core: &RyeosCore,
    surface: &crate::ui::presentation_state::SurfaceComposition,
) -> (Option<usize>, Option<usize>) {
    let Some(attention) = core.data.attention.as_ref() else {
        return (None, None);
    };
    let project_path = core
        .binding_attachment(&surface.binding().binding_attachment_id)
        .and_then(|attachment| attachment.project_path.as_deref());
    let of = |entries: &[crate::ui::dto::RyeosProjectCountDto], total: usize| match project_path {
        None => total,
        Some(path) => entries
            .iter()
            .find(|entry| entry.project_root.as_deref() == Some(path))
            .map_or(0, |entry| entry.count),
    };
    (
        Some(of(&attention.counts.by_project, attention.counts.total)),
        Some(of(&attention.running.by_project, attention.running.count)),
    )
}

fn session_vm(core: &RyeosCore) -> RyeosSessionVm {
    let fingerprint = core
        .data
        .dimension
        .as_ref()
        .map(|dimension| dimension.local_node.identity.fingerprint.clone());
    let browser = core.data.session.as_ref();
    let surface = core.binding_attachment(&core.root_attachment_id);
    RyeosSessionVm {
        session_id: browser
            .map(|session| session.session_id.clone())
            .unwrap_or_default(),
        project_path: surface.and_then(|attachment| attachment.project_path.clone()),
        root_ref: surface
            .map(|attachment| attachment.root_ref.clone())
            .unwrap_or_default(),
        title: core
            .active_surface()
            .map(|surface| surface.title().to_owned())
            .or_else(|| {
                surface.map(|attachment| attachment.presentation.definition.title().to_owned())
            })
            .unwrap_or_default(),
        surface_ordinal: core.active_surface().map(|surface| surface.ordinal()),
        surfaces: core
            .presentation
            .iter()
            .flat_map(|p| p.ordered_surfaces())
            .map(|surface| session::RyeosSurfaceChoiceVm {
                surface_instance_id: surface.id().clone(),
                ordinal: surface.ordinal(),
                title: surface.title().to_owned(),
                active: core
                    .active_surface()
                    .is_some_and(|active| active.id() == surface.id()),
                select_intent: RyeosUiIntent::SelectSurface {
                    surface_instance_id: surface.id().clone(),
                    binding: surface.binding().clone(),
                },
                rename_intent: core.composition_write_available().then(|| {
                    RyeosUiIntent::RenameSurface {
                        surface_instance_id: surface.id().clone(),
                        binding: surface.binding().clone(),
                        title: surface.title().to_owned(),
                    }
                }),
                close_intent: core.surface_close_available(surface.id()).then(|| {
                    RyeosUiIntent::CloseSurface {
                        surface_instance_id: surface.id().clone(),
                        binding: surface.binding().clone(),
                    }
                }),
                chip: surface_chip_vm(
                    core.binding_attachment(&surface.binding().binding_attachment_id)
                        .and_then(|attachment| attachment.presentation.definition.surface()),
                    fingerprint.as_deref(),
                ),
                needs_you: surface_attention_counts(core, surface).0,
                running: surface_attention_counts(core, surface).1,
            })
            .collect(),
        user_principal_id: browser.and_then(|session| session.user_principal_id.clone()),
        posture: surface
            .map(|attachment| attachment.posture)
            .unwrap_or_default(),
        // The active Surface's own binding states the project drawn: a rebind
        // replaces it with a later generation, while the root's never changes.
        project_chip: core
            .active_surface()
            .and_then(|active| core.binding_attachment(&active.binding().binding_attachment_id))
            .or(surface)
            .and_then(|attachment| {
                super::seat_project::project_chip(
                    &attachment.seat_project,
                    core.data.coverage_wording.as_ref(),
                )
            })
            .map(|chip| session::RyeosProjectChipVm {
                text: chip.text,
                tone: tone_from_name(Some(&chip.tone)),
            }),
    }
}

/// Launchable views: every view embedded in the effective surface
/// (they are ordinary `view:` items). Nothing
/// here names a product concept — labels and hints come from the items.
/// The `@facet:` references in a view's declarations that the current
/// seat fold cannot resolve. Defaulting refs (`@facet:x|…`) never gate —
/// they resolve to their default. Generic over the grammar; the engine
/// never names a facet.
pub(crate) fn unsatisfied_facets(core: &RyeosCore, binding: &ViewBinding) -> Vec<String> {
    let mut refs: Vec<String> = Vec::new();
    collect_required_facet_refs(&binding.body, &mut refs);
    for source in binding.sources.values() {
        collect_required_facet_refs(&source.params, &mut refs);
    }
    refs.sort();
    refs.dedup();
    let fold = core.seat.fold();
    let initial_route = core
        .active_view_set()
        .and_then(|view_set| core.insertion_attachment_id(view_set.id))
        .and_then(|attachment_id| core.binding_attachments.get(attachment_id))
        .map(|attachment| {
            serde_json::to_value(&attachment.initial_input_route).expect("InputRoute serializes")
        })
        .unwrap_or_else(|| serde_json::json!({}));
    refs.retain(|spec| {
        super::content::resolve_params(
            &serde_json::Value::String(format!("@facet:{spec}")),
            |key| {
                if key == super::seat::KEY_INPUT_ROUTE {
                    Some(initial_route.clone())
                } else if key == super::seat::KEY_SELECTION || key.starts_with("selection.") {
                    // Launcher availability describes a fresh mount in the
                    // active set, not an unrelated surface-global selection.
                    core.active_view_set()
                        .and_then(|set| core.selection_value_in_view_set(set.id, key))
                } else {
                    fold.get(key).cloned()
                }
            },
        )
        .is_null()
    });
    refs
}

fn collect_required_facet_refs(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(s) => {
            if let Some(rest) = s.strip_prefix("@facet:")
                && !rest.contains('|')
            {
                out.push(rest.to_string());
            }
        }
        serde_json::Value::Object(map) => {
            for nested in map.values() {
                collect_required_facet_refs(nested, out);
            }
        }
        serde_json::Value::Array(items) => {
            for nested in items {
                collect_required_facet_refs(nested, out);
            }
        }
        _ => {}
    }
}

fn transfer_contact_command_items(core: &RyeosCore) -> Vec<RyeosCommandChoice> {
    use super::event::UiTransferContactIntent as Contact;
    use super::transfer_export::{UiTransferExport, UiTransferExportContent};
    let Some(presentation) = core.presentation.as_ref() else {
        return Vec::new();
    };
    let Some(session) = core.data.session.as_ref() else {
        return Vec::new();
    };
    let Some(producer) = core.presentation_operations.producer.as_ref() else {
        return Vec::new();
    };
    if core.presentation_operations.replay_blocked || !core.producer_matches_membership(producer) {
        return Vec::new();
    }
    let root = presentation.root_binding();
    let Some(descriptor) = core.binding_attachment(&root.binding_attachment_id) else {
        return Vec::new();
    };
    let max_bytes = descriptor.binding_request_bounds.max_request_bytes;
    let mut items = Vec::new();
    let mut push = |transfer: &ryeos_ui_presentation_contract::transfer::TransferIdentity,
                    action: Contact,
                    label: String| {
        items.push(RyeosCommandChoice {
            label,
            hint: format!(
                "authenticated transfer {} · contact only",
                transfer.operation_id.chars().take(8).collect::<String>()
            ),
            intent: RyeosUiIntent::ContactTransfer {
                transfer: transfer.clone(),
                action,
            },
            secondary_intent: None,
            enabled: true,
        });
    };
    for (frame, lifecycle) in core.authenticated_transfer_proofs.values() {
        let transfer = &frame.transfer;
        if lifecycle.transfer() != transfer
            || ![&transfer.source, &transfer.destination]
                .into_iter()
                .all(|seat| {
                    session.presentations.iter().any(|member| {
                        member.presentation_id == seat.presentation_id
                            && member.thread_id.as_deref() == Some(seat.thread_id.as_str())
                            && member.chain_root_id.as_deref() == Some(seat.chain_root_id.as_str())
                    })
                })
        {
            continue;
        }
        let source = presentation.id().as_str() == transfer.source.presentation_id
            && producer.thread_id == transfer.source.thread_id;
        let destination = presentation.id().as_str() == transfer.destination.presentation_id
            && producer.thread_id == transfer.destination.thread_id;
        if source {
            if lifecycle.prepared().is_some()
                && lifecycle.committed().is_none()
                && lifecycle.aborted().is_none()
            {
                push(transfer, Contact::Abort, "Abort transfer".into());
                if lifecycle.accepted().is_some() {
                    push(transfer, Contact::Commit, "Commit transfer".into());
                }
            }
        } else if destination {
            if lifecycle.accepted().is_some()
                && lifecycle.committed().is_some()
                && lifecycle.activated().is_none()
                && lifecycle.retained().is_none()
                && lifecycle.released().is_none()
            {
                push(
                    transfer,
                    Contact::Activate,
                    "Activate accepted transfer".into(),
                );
            }
            if lifecycle.prepared().is_none()
                || lifecycle.accepted().is_some()
                || lifecycle.aborted().is_some()
                || lifecycle.committed().is_some()
                || lifecycle.retained().is_some()
                || lifecycle.released().is_some()
            {
                continue;
            }
            let Some(prepared) = lifecycle.prepared() else {
                continue;
            };
            let Ok(export) = UiTransferExport::from_preparation(prepared.record, max_bytes) else {
                continue;
            };
            match export.content {
                UiTransferExportContent::ViewSets { .. } => {
                    for surface in presentation.surfaces().values() {
                        push(
                            transfer,
                            Contact::AcceptTabs {
                                surface_instance_id: surface.id().clone(),
                            },
                            format!("Accept tabs into {}", surface.title()),
                        );
                    }
                }
                UiTransferExportContent::SurfaceMount { .. } => {
                    for surface in presentation.surfaces().values() {
                        for set in surface.view_sets() {
                            let target = surface.id().clone();
                            if set.root.is_none() {
                                push(transfer, Contact::AcceptView {
                                    surface_instance_id: target, view_set_id: set.id,
                                    placement: super::composition_operation::CompositionPlacement::First,
                                }, format!("Accept view into empty {}", set.title));
                                continue;
                            }
                            fn groups(
                                root: &crate::layout::LayoutTree,
                                output: &mut Vec<crate::ids::ViewGroupId>,
                            ) {
                                match root {
                                    crate::layout::LayoutTree::Group { group_id, .. } => {
                                        output.push(*group_id)
                                    }
                                    crate::layout::LayoutTree::Split { first, second, .. } => {
                                        groups(first, output);
                                        groups(second, output);
                                    }
                                }
                            }
                            let mut group_ids = Vec::new();
                            groups(set.root.as_ref().unwrap(), &mut group_ids);
                            for group_id in group_ids {
                                push(transfer, Contact::AcceptView {
                                    surface_instance_id: target.clone(), view_set_id: set.id,
                                    placement: super::composition_operation::CompositionPlacement::GroupTab { group_id, before: None },
                                }, format!("Accept view as tab in {}", set.title));
                            }
                            if set.tiles.contains_key(&set.focused_tile) {
                                for axis in [
                                    crate::layout::SplitAxis::Horizontal,
                                    crate::layout::SplitAxis::Vertical,
                                ] {
                                    push(transfer, Contact::AcceptView {
                                        surface_instance_id: target.clone(), view_set_id: set.id,
                                        placement: super::composition_operation::CompositionPlacement::Split {
                                            target: set.focused_tile, axis, before: false, ratio: 0.5,
                                        },
                                    }, format!("Accept view beside focus in {}", set.title));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if let Ok(replay) = core.acknowledged_composition_replay() {
        for freeze in replay.move_freezes.values() {
            let transfer = &freeze.transfer;
            if presentation.id().as_str() == transfer.source.presentation_id
                && producer.thread_id == transfer.source.thread_id
                && !core
                    .authenticated_cancellation_proofs
                    .contains_key(&transfer.operation_id)
            {
                push(transfer, Contact::CancelFreeze, "Cancel MOVE freeze".into());
            }
        }
    }
    items
}

fn transfer_begin_command_items(core: &RyeosCore) -> Vec<RyeosCommandChoice> {
    use super::event::UiTransferSourceSelection as Source;
    use super::transfer_export::UiTransferExportMode as Mode;
    let Some(presentation) = core.presentation.as_ref() else {
        return Vec::new();
    };
    let Some(session) = core.data.session.as_ref() else {
        return Vec::new();
    };
    let Some(producer) = core.presentation_operations.producer.as_ref() else {
        return Vec::new();
    };
    if !core.producer_matches_membership(producer) || !core.composition_write_available() {
        return Vec::new();
    }
    let Some(bounds) = core
        .binding_attachment(&presentation.root_binding().binding_attachment_id)
        .map(|binding| binding.binding_request_bounds)
    else {
        return Vec::new();
    };
    if bounds.max_request_bytes == 0 {
        return Vec::new();
    }
    let mut sources = Vec::new();
    for surface in presentation.ordered_surfaces() {
        if !surface.view_sets().is_empty() {
            sources.push((
                Source::SurfaceViewSets {
                    surface_instance_id: surface.id().clone(),
                },
                format!("all sets in {}", surface.title()),
            ));
        }
        for set in surface.view_sets() {
            sources.push((
                Source::ViewSet {
                    surface_instance_id: surface.id().clone(),
                    view_set_id: set.id,
                },
                format!("set {} in {}", set.title, surface.title()),
            ));
            if let Some(tile) = set.tiles.get(&set.focused_tile) {
                sources.push((
                    Source::MountedView {
                        instance_key: tile.instance_key.clone(),
                    },
                    format!("focused View in {}", set.title),
                ));
            }
        }
    }
    let destinations = session
        .presentations
        .iter()
        .filter(|member| {
            member.presentation_id != producer.presentation_id
                && member.thread_id.is_some()
                && member.chain_root_id.is_some()
                && session
                    .presentations
                    .iter()
                    .filter(|other| other.presentation_id == member.presentation_id)
                    .count()
                    == 1
        })
        .collect::<Vec<_>>();
    let mut items = Vec::new();
    for (source, source_label) in sources {
        for mode in [Mode::Move, Mode::Copy] {
            for destination in &destinations {
                let destination_label = destination
                    .surfaces
                    .first()
                    .map(|surface| surface.title.as_str())
                    .unwrap_or("other presentation");
                let mode_label = match mode {
                    Mode::Move => "Move",
                    Mode::Copy => "Copy",
                };
                let hint = match mode {
                    Mode::Move => "exact source capture; MOVE requires acknowledged freeze",
                    Mode::Copy => "fresh required inputs; no pins or drafts carried",
                };
                items.push(RyeosCommandChoice {
                    label: format!(
                        "{mode_label} {source_label} to {destination_label} ({})",
                        destination.presentation_id
                    ),
                    hint: hint.into(),
                    intent: RyeosUiIntent::BeginTransfer {
                        mode,
                        source: source.clone(),
                        destination_presentation_id: destination.presentation_id.clone(),
                    },
                    secondary_intent: None,
                    enabled: true,
                });
            }
        }
    }
    items
}

/// Focused table row affordances OTHER than its activate (Enter) intent.
/// Each is rebuilt as an `InvokeAffordance` from the row's raw record and
/// the view's declared affordances.
fn focused_row_command_items(
    core: &RyeosCore,
    focused: Option<&RyeosViewInstanceKey>,
) -> Vec<RyeosCommandChoice> {
    let Some(instance_key) = focused.cloned() else {
        return Vec::new();
    };
    // Focus may be a shared dialog or a captured mount, not the active tile.
    // Its affordances must come from that exact mounted View and binding.
    let Some(view_ref) = core.mounted_view_ref(&instance_key).map(str::to_owned) else {
        return Vec::new();
    };
    let Some(binding) = core.binding_for_instance(&instance_key, &view_ref) else {
        return Vec::new();
    };
    let Some(row) = focused_selected_table_row(core, focused) else {
        return Vec::new();
    };
    if row.raw.is_null() {
        return Vec::new();
    }
    let activate = binding
        .selection
        .as_ref()
        .and_then(|selection| selection.activate.as_deref());
    binding
        .affordances
        .iter()
        .filter_map(|aff| {
            let id = aff.get("id").and_then(|v| v.as_str())?;
            if Some(id) == activate {
                return None; // already the row's Enter intent
            }
            let eligibility = super::content::affordance_eligibility(aff, &row.raw);
            if !eligibility.visible {
                return None;
            }
            let label = aff
                .get("label")
                .and_then(|v| v.as_str())
                .unwrap_or(id)
                .to_string();
            // A group the view names (`category`) leads the hint, so one list
            // of a row's actions reads as Open / Decide / Triage.
            let hint = eligibility
                .disabled_reason
                .unwrap_or_else(|| "focused row".to_string());
            let hint = match aff.get("category").and_then(|v| v.as_str()) {
                Some(category) if !category.is_empty() => format!("{category} · {hint}"),
                _ => hint,
            };
            Some(RyeosCommandChoice {
                label,
                hint,
                intent: RyeosUiIntent::InvokeAffordance {
                    instance_key: instance_key.clone(),
                    view_ref: view_ref.clone(),
                    affordance_id: id.to_string(),
                    record: row.raw.clone(),
                },
                secondary_intent: None,
                enabled: eligibility.enabled,
            })
        })
        .collect()
}

fn context_command_items(
    core: &RyeosCore,
    focused: Option<&RyeosViewInstanceKey>,
) -> Vec<RyeosCommandChoice> {
    let mut items = Vec::new();
    // A failed turn the definition marks retryable offers retry: re-submit its
    // own input as a continuation, pre-filled for review (not one-click).
    // Surfaced two ways so it works everywhere: as the Inspect item's
    // Shift+Enter secondary, and as a distinct plain-Enter item for clients
    // that cannot send Shift+Enter.
    let retry = focused.and_then(|instance| retry_intent_for_focused_row(core, instance));

    if let Some(intent) = inspect_intent_for_focused_row(core, focused) {
        let hint = if retry.is_some() {
            "Enter inspect · Shift+Enter retry".to_string()
        } else {
            focused_selection_hint(core, focused).unwrap_or_else(|| "focused row".to_string())
        };
        items.push(RyeosCommandChoice {
            label: "Inspect selection".to_string(),
            hint,
            intent,
            secondary_intent: retry.clone(),
            enabled: true,
        });
    }

    if let Some(intent) = retry {
        items.push(RyeosCommandChoice {
            label: "Retry failed turn".to_string(),
            hint: "re-submit this failed turn (review, then Enter)".to_string(),
            intent,
            secondary_intent: None,
            enabled: true,
        });
    }

    // A pending ask docked in the focused timeline offers the view's answering
    // actions, so a client with no pointer can answer it too.
    if let Some(RyeosViewVm::Timeline { dock, .. }) =
        focused.and_then(|instance| view_vm_for_instance(core, instance))
    {
        for ask in dock {
            for action in ask.actions {
                if let Some(intent) = action.intent {
                    items.push(RyeosCommandChoice {
                        label: format!("{}: {}", action.label, ask.entry.label()),
                        hint: "pending ask".to_string(),
                        intent,
                        secondary_intent: None,
                        enabled: true,
                    });
                }
            }
        }
    }

    // The focused row's non-activate affordances (e.g. Cancel on a thread row),
    // so row management is reachable — the row's Enter intent is only the
    // activate affordance.
    items.extend(focused_row_command_items(core, focused));

    // Steering the active execution: offered only when the route has a head
    // thread. Each dispatches the shared SubmitThreadCommand → commands/submit.
    if let Some(head) = core.focused_input_route().thread {
        // "continue" is an operator follow-up — gate it on the substrate fact so
        // a machine-only thread (graph) doesn't offer an operator continue the
        // daemon refuses. "cancel" (terminate) applies to any active thread.
        //
        // No command-style "interrupt" item: the operator interrupts a running
        // directive by submitting text with Alt+Enter (a live cognition_in
        // redirect via threads/input) — "Interrupt" is reserved for that.
        use crate::ui::dto::ThreadControlCommand;
        let operator_continuable = core.thread_supports_operator_followup(&head) != Some(false);
        for (label, command) in [
            ("Continue thread", ThreadControlCommand::Continue),
            ("Cancel thread", ThreadControlCommand::Cancel),
        ] {
            items.push(RyeosCommandChoice {
                label: label.to_string(),
                hint: "active thread".to_string(),
                intent: RyeosUiIntent::SubmitThreadCommand { command },
                secondary_intent: None,
                enabled: command != ThreadControlCommand::Continue || operator_continuable,
            });
        }
    }

    items
}

#[cfg(test)]
pub(crate) fn available_command_items(core: &RyeosCore) -> Vec<RyeosCommandChoice> {
    let focused = core.focused_view_instance_key();
    available_command_items_with_focus(core, focused.as_ref())
}

/// Rebuild commands against a captured mounted origin without copying the seat log.
/// The ordinary command overlay continues to use live focus above.
pub(crate) fn available_command_items_with_focus(
    core: &RyeosCore,
    focused: Option<&RyeosViewInstanceKey>,
) -> Vec<RyeosCommandChoice> {
    let mut items = context_command_items(core, focused);
    items.extend(transfer_begin_command_items(core));
    items.extend(transfer_contact_command_items(core));
    items.extend(core.releasable_binding_attachment_items());
    // Reuse the exact projected Surface actions. The command launcher is a
    // shared dialog View, including in the terminal; labels are navigation,
    // never a replacement for the projection's binding/close guard.
    for surface in session_vm(core).surfaces {
        if !surface.active {
            items.push(RyeosCommandChoice {
                label: format!("Switch to {:02} {}", surface.ordinal, surface.title),
                hint: "select an open Surface".into(),
                intent: surface.select_intent,
                secondary_intent: None,
                enabled: core.composition_write_available()
                    && core
                        .presentation_operations
                        .producer
                        .as_ref()
                        .is_some_and(|producer| core.producer_matches_membership(producer)),
            });
        }
        if surface.active
            && let Some(RyeosUiIntent::RenameSurface {
                surface_instance_id,
                binding,
                ..
            }) = surface.rename_intent
        {
            items.push(RyeosCommandChoice {
                label: "Rename surface".into(),
                hint: "change the name of this Surface".into(),
                intent: RyeosUiIntent::BeginRename {
                    target: super::event::RyeosRenameTarget::Surface {
                        surface_instance_id,
                        binding,
                    },
                },
                secondary_intent: None,
                enabled: true,
            });
        }
        if let Some(close_intent) = surface.close_intent {
            items.push(RyeosCommandChoice {
                label: format!("Close surface {:02} {}", surface.ordinal, surface.title),
                hint: "close this exact Surface while preserving other open Surfaces".into(),
                intent: close_intent,
                secondary_intent: None,
                enabled: true,
            });
        }
    }
    // Presentation actions share the existing command overlay in both clients;
    // they are not executable Tool grants or session-local service routes.
    let can_open_document = core.supports_independent_documents
        && core
            .presentation_operations
            .producer
            .as_ref()
            .is_some_and(|producer| core.producer_matches_membership(producer))
        && !core.presentation_operations.replay_blocked
        && core
            .data
            .session
            .as_ref()
            .is_some_and(|session| !session.session_id.is_empty())
        && core.presentation.as_ref().is_some_and(|presentation| {
            let root = presentation.root_binding();
            core.binding_attachment(&root.binding_attachment_id)
                .is_some_and(|attachment| {
                    attachment.binding_generation == root.binding_generation
                        && attachment.binding_digest == root.binding_digest
                })
        });
    items.push(RyeosCommandChoice {
        label: "New presentation document".into(),
        hint: if core.supports_independent_documents {
            "prepare configured opening tabs, then choose an explicit link; keep this presentation open"
        } else {
            "this host does not support independent presentation documents"
        }
        .into(),
        intent: RyeosUiIntent::OpenNewPresentationDocument,
        secondary_intent: None,
        enabled: can_open_document,
    });
    items.push(RyeosCommandChoice {
        label: "New view set".into(),
        hint: "open an empty arrangement".into(),
        intent: RyeosUiIntent::NewViewSet,
        secondary_intent: None,
        enabled: core
            .active_surface_view_sets()
            .is_some_and(|sets| sets.len() < crate::surface::view_sets::MAX_VIEW_SETS),
    });
    let Some(view_set) = core.active_view_set() else {
        return items;
    };
    items.push(RyeosCommandChoice {
        label: "Duplicate view set".into(),
        hint: "copy this composition with independent mounted views and drafts".into(),
        intent: RyeosUiIntent::DuplicateViewSet {
            view_set_id: view_set.id,
        },
        secondary_intent: None,
        enabled: core
            .active_surface_view_sets()
            .is_some_and(|sets| sets.len() < crate::surface::view_sets::MAX_VIEW_SETS),
    });
    items.push(RyeosCommandChoice {
        label: "Rename view set".into(),
        hint: "change the name of this arrangement".into(),
        intent: RyeosUiIntent::BeginRename {
            target: super::event::RyeosRenameTarget::ViewSet {
                view_set_id: view_set.id,
            },
        },
        secondary_intent: None,
        enabled: core.composition_write_available(),
    });
    if let Some(instance) = focused {
        items.extend(
            selection_attachment_intents(core, instance)
                .into_iter()
                .map(|action| RyeosCommandChoice {
                    label: action.label,
                    hint: action.title,
                    intent: action.intent,
                    secondary_intent: None,
                    enabled: true,
                }),
        );
    }
    if view_set.tiles.contains_key(&view_set.focused_tile) {
        items.extend(
            placement_intents(core, view_set.focused_tile)
                .into_iter()
                .map(|action| RyeosCommandChoice {
                    label: action.label,
                    hint: action.title,
                    intent: action.intent,
                    secondary_intent: None,
                    enabled: true,
                }),
        );
        for destination in core.active_surface_view_sets().unwrap_or(&[]) {
            if destination.id == view_set.id {
                continue;
            }
            items.push(RyeosCommandChoice {
                label: format!("Move view to {}", destination.title),
                hint: "move this mounted view and its drafts; preserve its subject attachment"
                    .into(),
                intent: RyeosUiIntent::MoveTileToViewSet {
                    layout_guard: core.layout_guard(),
                    tile_id: view_set.focused_tile.0.to_string(),
                    view_set_id: destination.id,
                },
                secondary_intent: None,
                enabled: true,
            });
        }
        if let Some(presentation) = core.presentation.as_ref() {
            for surface in presentation.surfaces().values() {
                if core
                    .active_surface()
                    .is_some_and(|active| active.id() == surface.id())
                {
                    continue;
                }
                for destination in surface.view_sets() {
                    items.push(RyeosCommandChoice {
                        label: format!("Move view to {} / {}", surface.title(), destination.title),
                        hint: "move within this presentation; preserve binding, subject and drafts"
                            .into(),
                        intent: RyeosUiIntent::MoveTileToSurfaceViewSet {
                            layout_guard: core.layout_guard(),
                            tile_id: view_set.focused_tile.0.to_string(),
                            surface_instance_id: surface.id().clone(),
                            view_set_id: destination.id,
                        },
                        secondary_intent: None,
                        enabled: true,
                    });
                }
            }
        }
    }
    items.push(RyeosCommandChoice {
        label: "Close view set".into(),
        hint: "close this arrangement, not its running work; current input must be cleared first"
            .into(),
        intent: RyeosUiIntent::CloseViewSet {
            view_set_id: view_set.id,
        },
        secondary_intent: None,
        enabled: core
            .active_surface_view_sets()
            .is_some_and(|sets| sets.len() > 1)
            && core
                .input_buffers
                .iter()
                .filter(|(key, _)| {
                    view_set.tiles.values().any(|tile| {
                        super::model::InputBufferKey::storage_key_belongs_to(
                            key,
                            &tile.instance_key,
                        )
                    })
                })
                .all(|(_, input)| input.text.is_empty()),
    });
    items
}

fn inspect_intent_for_focused_row(
    core: &RyeosCore,
    focused: Option<&RyeosViewInstanceKey>,
) -> Option<RyeosUiIntent> {
    match intent_for_focused_row_at(core, focused)? {
        intent @ (RyeosUiIntent::InspectItem { .. }
        | RyeosUiIntent::InspectThread { .. }
        | RyeosUiIntent::InspectSummary { .. }
        | RyeosUiIntent::ReadFile { .. }) => Some(intent),
        _ => None,
    }
}

fn focused_selection_hint(
    core: &RyeosCore,
    focused: Option<&RyeosViewInstanceKey>,
) -> Option<String> {
    if let Some(row) = focused_selected_row(core, focused) {
        return Some(row.secondary.or(row.meta).unwrap_or(row.primary));
    }
    // Table lens: the first cell is the row's identifier.
    focused_selected_table_row(core, focused).and_then(|row| row.cells.into_iter().next())
}

fn mounted_dialogs(core: &RyeosCore) -> Vec<RyeosDialogVm> {
    let Some(presentation) = core.presentation.as_ref() else {
        return Vec::new();
    };
    presentation
        .dialogs()
        .values()
        .filter_map(|mount| {
            if !mount.is_open() {
                return None;
            }
            let key = mount.view().instance_key();
            core.binding_attachment_for_instance(key)?;
            Some(RyeosDialogVm {
                instance_key: key.clone(),
                title: mount.title().to_owned(),
                description: core
                    .binding_for_instance(key, mount.view().view_ref())
                    .and_then(|binding| binding.description.clone()),
                note: view_supplement(core, key, mount.view().view_ref())
                    .map(|supplement| supplement.frame_detail)
                    .filter(|note| !note.is_empty()),
                launcher: core
                    .binding_for_instance(key, mount.view().view_ref())
                    .is_some_and(|binding| {
                        binding.local_projection
                            == Some(super::local_projection::ViewLocalProjection::Launcher)
                    }),
                view: view_vm_for_instance(core, key)?,
                input: instance_input_vm(core, key, mount.view().view_ref()),
            })
        })
        .collect()
}

pub use super::keymap::shortcut_entries;
fn tile_intents(core: &RyeosCore, tile_id: TileId) -> Vec<RyeosTileIntentVm> {
    let Some(view_set) = core.active_view_set() else {
        return Vec::new();
    };
    let mut actions = placement_intents(core, tile_id);
    if let Some(tile) = view_set.tiles.get(&tile_id) {
        actions.extend(selection_attachment_intents(core, &tile.instance_key));
    }
    let tile_id = tile_id_text(tile_id);
    actions.push(RyeosTileIntentVm {
        label: "Close view".to_string(),
        title: "Close this view; its running work is unaffected".to_string(),
        intent: RyeosUiIntent::CloseTile { tile_id },
    });
    actions
}

fn selection_attachment_label(core: &RyeosCore, instance: &RyeosViewInstanceKey) -> Option<String> {
    // Placement never retargets an admitted view. Show its binding exception
    // independently of selection pin/follow, including selection-free views.
    let containing = core.view_set_for_instance(instance);
    let binding_label = core
        .binding_attachment_for_instance(instance)
        .and_then(|attachment| {
            (core.insertion_attachment_id(containing?.id)
                != Some(attachment.binding_attachment_id.as_str()))
            .then(|| {
                attachment
                    .project_path
                    .clone()
                    .unwrap_or_else(|| "Node scope".into())
            })
        });
    let participates = core
        .mounted_view_ref(instance)
        .and_then(|view_ref| core.binding_for_instance(instance, view_ref))
        .is_some_and(super::attachment::participates_in_selection);
    let selection_label = match core
        .selection_attachment_for_instance(instance)
        .filter(|_| participates)
    {
        Some(super::attachment::SelectionAttachment::Pinned { .. }) => {
            Some("Selection pinned".to_string())
        }
        Some(super::attachment::SelectionAttachment::RequiredSubject { input, .. }) => {
            Some(format!("Subject required · {input}"))
        }
        Some(super::attachment::SelectionAttachment::FollowViewSet { view_set_id }) => {
            (containing?.id != view_set_id).then(|| {
                core.view_sets()
                    .find(|set| set.id == view_set_id)
                    .map(|set| format!("Following {}", set.title))
                    .unwrap_or_else(|| "Selection owner unavailable".into())
            })
        }
        None => None,
    };
    match (binding_label, selection_label) {
        (Some(binding), Some(selection)) => Some(format!("{binding} · {selection}")),
        (Some(label), None) | (None, Some(label)) => Some(label),
        (None, None) => None,
    }
}

fn selection_attachment_intents(
    core: &RyeosCore,
    instance: &RyeosViewInstanceKey,
) -> Vec<RyeosTileIntentVm> {
    let Some(binding) = core
        .mounted_view_ref(instance)
        .and_then(|view_ref| core.binding_for_instance(instance, view_ref))
    else {
        return Vec::new();
    };
    if !super::attachment::participates_in_selection(binding) {
        return Vec::new();
    }
    let can_pin = !super::attachment::selection_dependencies(binding).is_empty();
    let current = core.selection_attachment_for_instance(instance);
    if let Some(super::attachment::SelectionAttachment::RequiredSubject { facets, .. }) = &current {
        return required_subject_actions(core, instance, facets);
    }
    let mut actions = Vec::new();
    if can_pin
        && !matches!(
            current,
            Some(super::attachment::SelectionAttachment::Pinned { .. })
        )
    {
        actions.push(RyeosTileIntentVm {
            label: "Pin this selection".into(),
            title: "Keep this view on the captured selection; later selections do not retarget it"
                .into(),
            intent: RyeosUiIntent::PinViewSelection {
                instance_key: instance.clone(),
            },
        });
    }
    if can_pin
        && core.active_view_set().map(|set| set.tiling.mode)
            != Some(crate::surface::TilingModeSpec::SingleLens)
    {
        actions.push(RyeosTileIntentVm {
            label: "Open pinned alongside".into(),
            title: "Open another instance fixed to this view's exact current selection".into(),
            intent: RyeosUiIntent::OpenPinnedViewAlongside {
                instance_key: instance.clone(),
            },
        });
    }
    for set in core.active_surface_view_sets().unwrap_or(&[]) {
        if matches!(&current, Some(super::attachment::SelectionAttachment::FollowViewSet { view_set_id }) if *view_set_id == set.id)
        {
            continue;
        }
        actions.push(RyeosTileIntentVm {
            label: format!("Follow selection in {}", set.title),
            title: "Explicitly reattach this view's selection; its composer route is unchanged"
                .into(),
            intent: RyeosUiIntent::FollowViewSetSelection {
                instance_key: instance.clone(),
                view_set_id: set.id,
            },
        });
    }
    actions
}

fn required_subject_actions(
    core: &RyeosCore,
    instance: &RyeosViewInstanceKey,
    facets: &[String],
) -> Vec<RyeosTileIntentVm> {
    let mut title_counts = std::collections::BTreeMap::new();
    for set in core.active_surface_view_sets().unwrap_or(&[]) {
        *title_counts.entry(set.title.as_str()).or_insert(0usize) += 1;
    }
    core.active_surface_view_sets()
        .unwrap_or(&[])
        .iter()
        .enumerate()
        .filter(|(_, set)| core.subject_values_from_view_set(set.id, facets).is_some())
        .flat_map(|(index, set)| {
            let label = if title_counts.get(set.title.as_str()).copied().unwrap_or(0) > 1 {
                format!("Use selection in {} · set {}", set.title, index + 1)
            } else {
                format!("Use selection in {}", set.title)
            };
            let follow_label = if title_counts.get(set.title.as_str()).copied().unwrap_or(0) > 1 {
                format!("Follow selection in {} · set {}", set.title, index + 1)
            } else {
                format!("Follow selection in {}", set.title)
            };
            [
                RyeosTileIntentVm {
                    title: format!(
                        "Pin the exact current selection to {} without changing its binding",
                        instance.as_str()
                    ),
                    label,
                    intent: RyeosUiIntent::SupplyRequiredSubject {
                        instance_key: instance.clone(),
                        source_view_set_id: set.id,
                    },
                },
                RyeosTileIntentVm {
                    title: "Follow this set as its compatible selection changes".into(),
                    label: follow_label,
                    intent: RyeosUiIntent::FollowViewSetSelection {
                        instance_key: instance.clone(),
                        view_set_id: set.id,
                    },
                },
            ]
        })
        .collect()
}

/// Both renderers receive exact mounted coordinates from this projection.
/// Do not reconstruct placement authority from browser labels or DOM order.
fn placement_intents(core: &RyeosCore, tile_id: TileId) -> Vec<RyeosTileIntentVm> {
    let Some(view_set) = core.active_view_set() else {
        return Vec::new();
    };
    use crate::view_set::FocusDirection;

    if !view_set.tiles.contains_key(&tile_id) {
        return Vec::new();
    }
    let guard = core.layout_guard();
    let mut actions = Vec::new();
    if view_set.tiling.mode == crate::surface::TilingModeSpec::MasterStack
        && view_set.tile_ids().len() > 1
        && view_set.tile_ids().first().copied() != Some(tile_id)
    {
        actions.push(RyeosTileIntentVm {
            label: "Promote to master".into(),
            title: "Promote this exact mounted view without changing its subject".into(),
            intent: RyeosUiIntent::PromoteTileToMaster {
                layout_guard: guard.clone(),
                tile_id: tile_id_text(tile_id),
            },
        });
    }
    if let Some(tabs) = view_set
        .root
        .as_ref()
        .and_then(|root| root.group_tabs(tile_id))
        && let Some(index) = tabs.iter().position(|candidate| *candidate == tile_id)
    {
        if index > 0 {
            actions.push(RyeosTileIntentVm {
                label: "Move tab left".into(),
                title: "Move this view one place earlier in its current group".into(),
                intent: RyeosUiIntent::MoveTileToGroup {
                    layout_guard: guard.clone(),
                    tile_id: tile_id_text(tile_id),
                    target_tile_id: tile_id_text(tabs[index - 1]),
                    index: index - 1,
                },
            });
        }
        if index + 1 < tabs.len() {
            actions.push(RyeosTileIntentVm {
                label: "Move tab right".into(),
                title: "Move this view one place later in its current group".into(),
                intent: RyeosUiIntent::MoveTileToGroup {
                    layout_guard: guard.clone(),
                    tile_id: tile_id_text(tile_id),
                    target_tile_id: tile_id_text(tabs[index + 1]),
                    // The source is removed before insertion, so the position
                    // after its next sibling is the original index + 1.
                    index: index + 1,
                },
            });
        }
    }
    for target_id in view_set.tile_ids() {
        if target_id == tile_id {
            continue;
        }
        let Some(target) = view_set.tiles.get(&target_id) else {
            continue;
        };
        let target_label = format!("{} · {}", tile_title(core, target), target_id.0);
        for (label, edge) in [
            ("Left of", FocusDirection::Left),
            ("Right of", FocusDirection::Right),
            ("Above", FocusDirection::Up),
            ("Below", FocusDirection::Down),
        ] {
            actions.push(RyeosTileIntentVm {
                label: format!("{label} {target_label}"),
                title: "Move this mounted view, preserving its subject and draft".into(),
                intent: RyeosUiIntent::MoveTileBeside {
                    layout_guard: guard.clone(),
                    tile_id: tile_id_text(tile_id),
                    target_tile_id: tile_id_text(target_id),
                    edge,
                },
            });
        }
        actions.push(RyeosTileIntentVm {
            label: format!("Group with {target_label}"),
            title: "Move this view into the destination tab group".into(),
            intent: RyeosUiIntent::MoveTileToGroup {
                layout_guard: guard.clone(),
                tile_id: tile_id_text(tile_id),
                target_tile_id: tile_id_text(target_id),
                index: 0,
            },
        });
    }
    actions
}

pub(crate) fn intent_for_focused_row(core: &RyeosCore) -> Option<RyeosUiIntent> {
    let focused = core.focused_view_instance_key();
    intent_for_focused_row_at(core, focused.as_ref())
}

fn intent_for_focused_row_at(
    core: &RyeosCore,
    focused: Option<&RyeosViewInstanceKey>,
) -> Option<RyeosUiIntent> {
    if let Some(instance_key) = focused.cloned()
        && let Some((_view_ref, field)) = field_vm_for_instance(core, &instance_key)
        && let Some(intent) = field.selected_activation_intent()
    {
        return Some(intent);
    }
    // Feed lens: activation acts on the entry under the point (e.g. enter a
    // forked subthread, inspect an error terminal), not a row.
    if let Some(entry) = focused.and_then(|instance| focused_timeline_entry(core, instance)) {
        return match entry {
            RyeosTimelineEntryVm::Line { intent, .. } => intent,
            _ => None,
        };
    }
    if let Some(intent) = focused_selected_row(core, focused).and_then(|row| row.intent) {
        return Some(intent);
    }
    // Table lens: rows carry the same activation affordance, on a distinct VM.
    focused_selected_table_row(core, focused).and_then(|row| row.intent)
}

/// The row under the point in the exact focused mount, if the point is on a row. The
/// rows widget indexes by the flat cursor; sections carry the selection on the
/// row VM itself (the point may instead be on a collapsed header → no row).
fn focused_selected_row(
    core: &RyeosCore,
    focused: Option<&RyeosViewInstanceKey>,
) -> Option<RyeosRowVm> {
    let instance_key = focused?;
    match view_vm_for_instance(core, instance_key)? {
        RyeosViewVm::Rows { rows, .. } => rows.into_iter().find(|row| row.selected),
        RyeosViewVm::Sections { sections, .. } => sections
            .into_iter()
            .flat_map(|section| section.rows)
            .find(|row| row.selected),
        _ => None,
    }
}

/// The table row under the point in the exact focused mount. Table rows are a distinct
/// VM (`RyeosTableRowVm`, columnar cells) from the rows widget, so they need
/// their own selection projection — same flat cursor, different shape.
fn focused_selected_table_row(
    core: &RyeosCore,
    focused: Option<&RyeosViewInstanceKey>,
) -> Option<RyeosTableRowVm> {
    let instance_key = focused?;
    match view_vm_for_instance(core, instance_key)? {
        RyeosViewVm::Table { rows, .. } => rows.into_iter().find(|row| row.selected),
        _ => None,
    }
}

fn selected_cursor(core: &RyeosCore, tile_id: TileId) -> Option<usize> {
    let view_set = core.active_view_set()?;
    let tile = view_set.tiles.get(&tile_id)?;
    match &tile.local {
        ViewLocalState::GenericList { cursor, .. } => Some(*cursor),
        ViewLocalState::None | ViewLocalState::Field(_) => None,
    }
}

fn selected_collapsed(
    core: &RyeosCore,
    tile_id: TileId,
) -> Option<&std::collections::BTreeSet<usize>> {
    let view_set = core.active_view_set()?;
    match &view_set.tiles.get(&tile_id)?.local {
        ViewLocalState::GenericList { collapsed, .. } => Some(collapsed),
        ViewLocalState::None | ViewLocalState::Field(_) => None,
    }
}

fn selected_timeline_folds(
    core: &RyeosCore,
    tile_id: TileId,
) -> Option<&std::collections::BTreeMap<String, bool>> {
    let view_set = core.active_view_set()?;
    match &view_set.tiles.get(&tile_id)?.local {
        ViewLocalState::GenericList { timeline_folds, .. } => Some(timeline_folds),
        ViewLocalState::None | ViewLocalState::Field(_) => None,
    }
}

type SelectedRowState<'a> = (
    Option<&'a std::collections::BTreeSet<String>>,
    Option<&'a std::collections::BTreeSet<String>>,
    Option<&'a std::collections::BTreeMap<String, crate::view_set::RowFlash>>,
);

fn selected_row_state(core: &RyeosCore, tile_id: TileId) -> SelectedRowState<'_> {
    let Some(view_set) = core.active_view_set() else {
        return (None, None, None);
    };
    match view_set.tiles.get(&tile_id).map(|tile| &tile.local) {
        Some(ViewLocalState::GenericList {
            expanded_rows,
            collapsed_tree_rows,
            changed_rows,
            ..
        }) => (
            Some(expanded_rows),
            Some(collapsed_tree_rows),
            Some(changed_rows),
        ),
        _ => (None, None, None),
    }
}

fn health_label(core: &RyeosCore) -> String {
    // Authenticated transport is not a node-wide operational health claim.
    // Neutral presentations require no dimension observation to connect.
    let freshness = core.runtime.transport.overall_freshness();
    let transport = match freshness {
        RyeosTransportFreshness::Connecting => "connecting",
        RyeosTransportFreshness::Current => "connected",
        RyeosTransportFreshness::Reconnecting => "reconnecting",
        RyeosTransportFreshness::GapResnapshotRequired => "resynchronization required",
        RyeosTransportFreshness::ExpiredOrRevoked => "session expired or revoked",
    };
    transport.to_owned()
}

fn ryeos_version(core: &RyeosCore) -> String {
    core.data
        .dimension
        .as_ref()
        .and_then(|dimension| dimension.local_node.status.get("version"))
        .and_then(|v| v.as_str())
        .map(normalize_version_label)
        .unwrap_or_else(|| {
            option_env!("RYEOS_BUILD_VERSION")
                .unwrap_or("unqualified")
                .to_string()
        })
}

fn normalize_version_label(version: &str) -> String {
    version.trim().trim_start_matches("ryeosd-").to_string()
}

fn tone_for_health(value: &str) -> RyeosTone {
    match value {
        "connected" => RyeosTone::Good,
        "reconnecting" | "resynchronization required" => RyeosTone::Warn,
        "session expired or revoked" => RyeosTone::Danger,
        _ => RyeosTone::Neutral,
    }
}

fn subtitle(core: &RyeosCore) -> String {
    let Some(view_set) = core.active_view_set() else {
        return String::new();
    };
    core.insertion_attachment_id(view_set.id)
        .and_then(|id| core.binding_attachment(id))
        .map(|attachment| {
            attachment
                .project_path
                .clone()
                .unwrap_or_else(|| "Node scope".into())
        })
        .unwrap_or_else(|| "Binding unavailable".into())
}

fn tile_id_text(id: TileId) -> String {
    id.0.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::keymap::{RyeosKey, RyeosKeyEvent, RyeosKeyModifiers, ryeos_key_command};

    fn spec_with_mark(mark: crate::surface::SurfaceChipMarkSpec) -> crate::surface::SurfaceSpec {
        let mut spec = crate::surface::builtin_default();
        spec.chip.mark = mark;
        spec
    }

    #[test]
    fn key_chip_carries_the_node_fingerprint() {
        let spec = spec_with_mark(crate::surface::SurfaceChipMarkSpec::Key);
        let chip = surface_chip_vm(Some(&spec), Some("fp:abc123"));
        assert_eq!(chip.mark, RyeosChipMarkVm::Key);
        assert_eq!(chip.fingerprint.as_deref(), Some("fp:abc123"));
        assert!(!chip.authored_in_project);
    }

    #[test]
    fn key_chip_without_a_fingerprint_has_none() {
        let spec = spec_with_mark(crate::surface::SurfaceChipMarkSpec::Key);
        assert_eq!(surface_chip_vm(Some(&spec), None).fingerprint, None);
        assert_eq!(surface_chip_vm(Some(&spec), Some("")).fingerprint, None);
    }

    #[test]
    fn non_key_chips_never_carry_a_fingerprint() {
        for mark in [
            crate::surface::SurfaceChipMarkSpec::Grid,
            crate::surface::SurfaceChipMarkSpec::Initial,
        ] {
            let spec = spec_with_mark(mark);
            assert_eq!(
                surface_chip_vm(Some(&spec), Some("fp:abc123")).fingerprint,
                None
            );
        }
        assert_eq!(
            surface_chip_vm(None, Some("fp:abc123")).mark,
            RyeosChipMarkVm::Initial
        );
    }

    #[test]
    fn chip_marks_project_authorship_from_the_daemon_marker() {
        let mut spec = crate::surface::builtin_default();
        spec.authorship = Some(crate::ui::content::ItemAuthorship {
            space: "project".into(),
            trust_class: "untrusted_project".into(),
            item_ref: None,
            signer: None,
            source_refs: Vec::new(),
        });
        assert!(surface_chip_vm(Some(&spec), None).authored_in_project);
    }
    use crate::ui::reducer::test_support::core as test_support_core;
    use crate::ui::reducer::test_support::*;
    use crate::ui::{RyeosEffect, RyeosEffectKind, RyeosEvent, RyeosUiEvent};
    use serde_json::json;

    fn coverage_binding() -> ViewBinding {
        serde_json::from_value(json!({
            "widget": "table",
            "sources": {"default": {
                "ref": "service:test/list", "collection": "threads", "coverage": "coverage"
            }}
        }))
        .unwrap()
    }

    fn coverage_response(state: &str, reason: &str) -> Value {
        json!({"threads": [], "coverage": {"state": state, "reason": reason}})
    }

    fn wording() -> crate::ui::dto::RyeosCoverageWordingDto {
        crate::ui::dto::RyeosCoverageWordingDto::from_response(&json!({
            "schema_version": "ryeos.ui.coverage_wording.v1",
            "fallback": {"label": "Coverage is not known.", "tone": "none"},
            "states": {
                "observed": {"label": "Observed.", "tone": "none"},
                "partial": {"label": "Part is shown.", "tone": "warn"},
                "failed": {"label": "Could not be read.", "tone": "danger"},
                "unavailable": {"label": "Not available.", "tone": "warn"},
            },
            "reasons": {
                "projection_locator_not_exhaustive": {"label": "May be missing some.", "tone": "accent"},
            },
        }))
        .unwrap()
    }

    #[test]
    fn authored_table_coverage_never_infers_completeness_from_rows() {
        let binding = coverage_binding();
        let observed = table_source_coverage(
            &binding,
            &json!({"threads":[{"thread_id":"T-one"}], "coverage":{
                "state":"observed", "reason":"projection_locator_not_exhaustive"
            }}),
            None,
        )
        .unwrap();
        assert_eq!(observed.state, "observed");
        assert_eq!(observed.reason, "projection_locator_not_exhaustive");
        let missing = table_source_coverage(&binding, &json!({"threads":[]}), None).unwrap();
        assert_eq!(missing.state, "unavailable");
        assert_eq!(missing.reason, "coverage_not_reported");
        for state in ["partial", "failed", "unavailable"] {
            let response = coverage_response(state, "bounded_live_enumeration");
            let report = table_source_coverage(&binding, &response, None).unwrap();
            assert_eq!(report.state, state);
        }
        let response = coverage_response("unavailable", "kind_not_registered");
        let unavailable = table_source_coverage(&binding, &response, None).unwrap();
        assert_eq!(unavailable.state, "unavailable");
        assert_eq!(unavailable.reason, "kind_not_registered");
    }

    #[test]
    fn a_known_state_and_reason_take_the_reasons_sentence_and_tone() {
        let words = wording();
        let response = coverage_response("observed", "projection_locator_not_exhaustive");
        let coverage = table_source_coverage(&coverage_binding(), &response, Some(&words));
        let coverage = coverage.unwrap();
        assert_eq!(coverage.label, "May be missing some.");
        assert_eq!(coverage.tone, RyeosTone::Accent);
    }

    #[test]
    fn an_unknown_reason_takes_the_states_sentence_and_never_the_code() {
        let words = wording();
        let response = coverage_response("partial", "something_new");
        let coverage = table_source_coverage(&coverage_binding(), &response, Some(&words));
        let coverage = coverage.unwrap();
        assert_eq!(coverage.label, "Part is shown.");
        assert_eq!(coverage.tone, RyeosTone::Warn);
        assert!(!coverage.label.contains("something_new"));
    }

    #[test]
    fn a_state_the_wording_does_not_list_takes_the_fallback_sentence() {
        let words = wording();
        // `complete` is a valid state with no entry in this wording; a reason
        // the wording does know does not rescue an unknown state.
        let response = coverage_response("complete", "projection_locator_not_exhaustive");
        let coverage = table_source_coverage(&coverage_binding(), &response, Some(&words));
        let coverage = coverage.unwrap();
        assert_eq!(coverage.label, "Coverage is not known.");
        assert_eq!(coverage.tone, RyeosTone::Neutral);
    }

    #[test]
    fn missing_wording_fails_closed_with_the_unknown_sentence() {
        let response = coverage_response("complete", "ready");
        let coverage = table_source_coverage(&coverage_binding(), &response, None).unwrap();
        assert_eq!(coverage.label, COVERAGE_UNKNOWN_LABEL);
        assert_eq!(coverage.label, "This page's coverage is not known.");
        assert_eq!(coverage.tone, RyeosTone::Neutral);
    }

    #[test]
    fn the_wording_response_refuses_a_stale_contract_bad_tone_and_empty_sentence() {
        let good = json!({
            "schema_version": "ryeos.ui.coverage_wording.v1",
            "fallback": {"label": "x", "tone": "none"}, "states": {}, "reasons": {},
        });
        assert!(crate::ui::dto::RyeosCoverageWordingDto::from_response(&good).is_ok());
        let mut stale = good.clone();
        stale["schema_version"] = json!("ryeos.ui.coverage_wording.v0");
        assert!(crate::ui::dto::RyeosCoverageWordingDto::from_response(&stale).is_err());
        let mut tone = good.clone();
        tone["fallback"]["tone"] = json!("loud");
        assert!(crate::ui::dto::RyeosCoverageWordingDto::from_response(&tone).is_err());
        let mut empty = good.clone();
        empty["fallback"]["label"] = json!(" ");
        assert!(crate::ui::dto::RyeosCoverageWordingDto::from_response(&empty).is_err());
    }

    fn tile_default_source_key(core: &RyeosCore, tile_id: TileId) -> String {
        super::super::source_key::RyeosSourceInstanceKey::named(
            core.active_view_set().unwrap().tiles[&tile_id]
                .instance_key
                .clone(),
            "default",
        )
        .encode()
    }

    fn input_tile_key(core: &RyeosCore) -> RyeosViewInstanceKey {
        core.active_view_set()
            .unwrap()
            .tiles
            .values()
            .next()
            .unwrap()
            .instance_key
            .clone()
    }

    fn tile_input(vm: &RyeosViewModel) -> RyeosInputVm {
        let Some(RyeosLayoutNodeVm::Tile { input, .. }) =
            vm.view_set.as_ref().and_then(|set| set.root.as_ref())
        else {
            panic!("one tile")
        };
        input.clone().expect("the tile declares input")
    }

    #[test]
    fn failed_source_renders_error_instead_of_loading_forever() {
        let view_ref = "view:test/threads";
        let mut core = session_with_views(
            json!({view_ref:{"widget":"rows","sources":{"default":{
            "ref":"service:threads/list","collection":"rows"}}}}),
            json!([view_ref]),
        );
        let tile = core.active_view_set().unwrap().focused_tile;
        let instance_key = core.active_view_set().unwrap().tiles[&tile]
            .instance_key
            .clone();
        let source_key = super::super::source_key::RyeosSourceInstanceKey::named(
            instance_key.clone(),
            "default",
        )
        .encode();
        core.data
            .source_errors
            .insert(source_key, "metadata type mismatch".into());

        let view = bound_view_vm_keyed(
            &core,
            &instance_key,
            RowLocalState {
                cursor: None,
                collapsed: None,
                timeline_folds: None,
                expanded_rows: None,
                collapsed_tree_rows: None,
                changed_rows: None,
            },
            view_ref,
        );
        match view {
            RyeosViewVm::Placeholder { message, .. } => {
                assert!(message.contains("failed"));
                assert!(message.contains("metadata type mismatch"));
                assert!(!message.contains("loading"));
            }
            other => panic!("expected source error placeholder, got {other:?}"),
        }
    }

    /// A view the session admitted no source for (its only source needs a
    /// project, in a session without one) fetches nothing, so it is not
    /// drawn as loading.
    #[test]
    fn a_view_with_no_admitted_source_is_unresolved_not_loading() {
        let view_ref = "view:test/needs-project";
        let core = session_with_views(
            json!({view_ref:{"widget":"table","sources":{},
            "projections":{"columns":[{"label":"thread","field":"thread_id"}]}}}),
            json!([view_ref]),
        );
        let tile = core.active_view_set().unwrap().focused_tile;
        let instance_key = core.active_view_set().unwrap().tiles[&tile]
            .instance_key
            .clone();
        let view = bound_view_vm_keyed(
            &core,
            &instance_key,
            RowLocalState {
                cursor: None,
                collapsed: None,
                timeline_folds: None,
                expanded_rows: None,
                collapsed_tree_rows: None,
                changed_rows: None,
            },
            view_ref,
        );
        match view {
            RyeosViewVm::Placeholder { message, .. } => {
                assert_eq!(
                    message,
                    "unresolved: Source subject or required context is unresolved"
                );
            }
            other => panic!("expected an unresolved placeholder, got {other:?}"),
        }
    }

    fn source_status_fixture(widget: Value) -> (RyeosCore, TileId) {
        let core = session_with_views(
            json!({"view:test/source-status":widget}),
            json!(["view:test/source-status"]),
        );
        let tile = core.active_view_set().unwrap().focused_tile;
        (core, tile)
    }

    fn table_with_roles() -> (RyeosCore, TileId) {
        let (mut core, tile) = source_status_fixture(json!({
            "widget": "table",
            "sources": {"default": {
                "ref": "service:test/list", "collection": "rows", "coverage": "coverage"
            }},
            "projections": {"columns": [
                {"label": "id", "field": "id", "role": "id"},
                {"label": "path", "field": "path", "role": "path"},
                {"label": "state", "field": "state", "role": "status"},
                {"label": "n", "field": "n", "role": "count"},
                {"label": "digest", "field": "digest", "role": "hash"},
                {"label": "plain", "field": "plain"},
                {"label": "odd", "field": "odd", "role": "sparkle"}
            ]}
        }));
        let key = tile_default_source_key(&core, tile);
        core.data.sources.insert(
            key,
            json!({
                "rows": [{"id": "T-1", "path": "a/b", "state": "running", "n": 3,
                          "digest": "abcdef0123456789", "plain": "x", "odd": "y"}],
                "coverage": {"state": "observed", "reason": "projection_locator_not_exhaustive"}
            }),
        );
        (core, tile)
    }

    #[test]
    fn a_table_view_model_carries_each_columns_role() {
        use crate::ui::content::ColumnRole;
        let (core, tile) = table_with_roles();
        let RyeosViewVm::Table {
            columns,
            column_roles,
            ..
        } = bound_view_vm(&core, tile, "view:test/source-status")
        else {
            panic!("table")
        };
        assert_eq!(columns.len(), column_roles.len());
        // A column with no role, or a word outside the closed set, is text.
        assert_eq!(
            column_roles,
            [
                ColumnRole::Id,
                ColumnRole::Path,
                ColumnRole::Status,
                ColumnRole::Count,
                ColumnRole::Hash,
                ColumnRole::Text,
                ColumnRole::Text,
            ]
        );
    }

    #[test]
    fn every_authored_role_word_names_one_role() {
        use crate::ui::content::ColumnRole;
        let words = [
            ("text", ColumnRole::Text),
            ("id", ColumnRole::Id),
            ("ref", ColumnRole::Ref),
            ("path", ColumnRole::Path),
            ("kind", ColumnRole::Kind),
            ("status", ColumnRole::Status),
            ("time", ColumnRole::Time),
            ("count", ColumnRole::Count),
            ("hash", ColumnRole::Hash),
            ("action", ColumnRole::Action),
        ];
        for (word, role) in words {
            assert_eq!(ColumnRole::from_word(word), Some(role), "{word}");
            let wire = serde_json::to_value(role).unwrap();
            assert_eq!(wire, json!(word), "{word} is the wire name");
        }
        assert_eq!(ColumnRole::from_word("sparkle"), None);
    }

    #[test]
    fn a_table_resolves_its_coverage_line_from_the_loaded_wording() {
        let (mut core, tile) = table_with_roles();
        let line = |core: &RyeosCore| {
            let RyeosViewVm::Table { coverage, .. } =
                bound_view_vm(core, tile, "view:test/source-status")
            else {
                panic!("table")
            };
            coverage.expect("the source declares coverage")
        };
        // Nothing loaded: the fixed unknown sentence, never the codes.
        let before = line(&core);
        assert_eq!(before.label, COVERAGE_UNKNOWN_LABEL);
        assert_eq!(before.reason, "projection_locator_not_exhaustive");
        core.data.coverage_wording = Some(wording());
        let after = line(&core);
        assert_eq!(after.label, "May be missing some.");
        assert_eq!(after.tone, RyeosTone::Accent);
    }

    #[test]
    fn a_table_waits_for_the_signed_row_bound_and_then_shows_its_rows() {
        let (mut core, tile) = table_with_roles();
        let read = |core: &RyeosCore| {
            let RyeosViewVm::Table {
                total_rows,
                source_status,
                ..
            } = bound_view_vm(core, tile, "view:test/source-status")
            else {
                panic!("table")
            };
            (total_rows, source_status.map(|status| status.state))
        };
        // No wording yet: the bound is not known, so no row is drawn and the
        // table says it is loading, never that it is empty.
        core.data.coverage_wording = None;
        assert_eq!(read(&core), (0, Some("loading".to_owned())));
        // Wording that states a bound: the rows are drawn, the wait is over.
        core.data.coverage_wording = Some(wording());
        let (rows, status) = read(&core);
        assert_eq!(rows, 1);
        assert_ne!(status.as_deref(), Some("loading"));
        // Wording that states no bound is an unbounded source: rows draw too.
        let mut unbounded = wording();
        unbounded.limits.source_rows = None;
        core.data.coverage_wording = Some(unbounded);
        assert_eq!(read(&core).0, 1);
    }

    #[test]
    fn shipped_tables_name_the_roles_their_fields_obviously_are() {
        use crate::ui::content::{ColumnRole, ViewBinding, table_columns};
        let history: ViewBinding = serde_yaml::from_str(include_str!(
            "../../../../../bundles/ryeos-ui/.ryeos/views/ryeos/threads/history.yaml"
        ))
        .unwrap();
        let roles = table_columns(&history)
            .iter()
            .map(|column| (column.label.clone(), column.role))
            .collect::<Vec<_>>();
        assert_eq!(
            roles,
            [
                ("thread".to_owned(), ColumnRole::Id),
                ("kind".to_owned(), ColumnRole::Kind),
                ("item".to_owned(), ColumnRole::Ref),
                ("project".to_owned(), ColumnRole::Text),
                ("status".to_owned(), ColumnRole::Status),
                ("created".to_owned(), ColumnRole::Time),
            ]
        );
    }

    #[test]
    fn sections_report_independent_failure_and_unresolved_instead_of_empty_success() {
        let (mut core, tile) = source_status_fixture(json!({
            "widget": "sections",
            "sources": {"good": {"ref":"service:good"}, "denied": {"ref":"service:denied"}, "unresolved": {"ref":"service:unresolved"}},
            "sections": [
                {"title":"Good", "source_channel":"good", "collection":"rows", "projection":{"primary":"name"}},
                {"title":"Denied", "source_channel":"denied", "collection":"rows"},
                {"title":"Unresolved", "source_channel":"unresolved", "collection":"rows"}
            ]
        }));
        let instance = core.active_view_set().unwrap().tiles[&tile]
            .instance_key
            .clone();
        let key = |channel: &str| {
            super::super::source_key::RyeosSourceInstanceKey::named(instance.clone(), channel)
                .encode()
        };
        core.data
            .sources
            .insert(key("good"), json!({"rows":[{"name":"visible"}]}));
        core.data.source_errors.insert(
            key("denied"),
            super::super::effect::RyeosUiError::definite("service_cap_denied", "Access denied"),
        );
        core.data.source_unresolved.insert(key("unresolved"), true);
        let RyeosViewVm::Sections { sections, .. } =
            bound_view_vm(&core, tile, "view:test/source-status")
        else {
            panic!("sections")
        };
        assert_eq!(sections[0].rows[0].primary, "visible");
        assert!(sections[0].source_status.is_none());
        let denied = sections[1].source_status.as_ref().unwrap();
        assert_eq!(denied.state, "failed");
        assert_eq!(denied.message, "Access denied");
        assert!(!denied.stale);
        assert!(sections[1].rows.is_empty());
        assert_eq!(
            sections[2].source_status.as_ref().unwrap().state,
            "unresolved"
        );
    }

    #[test]
    fn timeline_loading_uses_its_source_not_an_unrelated_conversation_route() {
        let (mut core, tile) = source_status_fixture(json!({
            "widget": "timeline",
            "sources": {"default":{"ref":"service:events/node", "collection":"events"}}
        }));
        assert!(core.focused_input_route().chain_root.is_none());
        let RyeosViewVm::Timeline {
            source_status,
            entries,
            ..
        } = bound_view_vm(&core, tile, "view:test/source-status")
        else {
            panic!("waiting timeline")
        };
        let status = source_status.expect("a waiting timeline reports loading");
        assert_eq!(status.state, "loading");
        assert!(entries.is_empty());
        assert!(!status.message.contains("conversation"));
        let key = tile_default_source_key(&core, tile);
        core.data
            .source_errors
            .insert(key, "Denied event source".into());
        let RyeosViewVm::Timeline { source_status, .. } =
            bound_view_vm(&core, tile, "view:test/source-status")
        else {
            panic!("failed timeline")
        };
        let status = source_status.expect("a failed timeline reports the failure");
        assert_eq!(status.state, "failed");
        assert!(status.message.contains("Denied event source"));
    }

    #[test]
    fn refresh_failure_keeps_rows_only_with_explicit_stale_status() {
        let (mut core, tile) = source_status_fixture(json!({
            "widget": "table", "sources": {"default":{"ref":"service:list", "collection":"rows"}},
            "projections": {"columns":[{"label":"Name", "field":"name"}]}
        }));
        let key = tile_default_source_key(&core, tile);
        core.data
            .sources
            .insert(key.clone(), json!({"rows":[{"name":"last observed"}]}));
        core.data.source_stored_epoch.insert(key.clone(), 10);
        core.data.source_epoch.insert(key.clone(), 11);
        assert_eq!(source_status(&core, &key).unwrap().state, "refreshing");
        core.data
            .source_errors
            .insert(key.clone(), "Refresh refused".into());
        let RyeosViewVm::Table {
            rows,
            source_status: Some(status),
            ..
        } = bound_view_vm(&core, tile, "view:test/source-status")
        else {
            panic!("stale table")
        };
        assert_eq!(rows[0].cells[0], "last observed");
        assert_eq!(status.state, "failed");
        assert!(status.stale);
        core.data.source_errors.remove(&key);
        core.data.source_stored_epoch.insert(key.clone(), 11);
        assert!(source_status(&core, &key).is_none());
    }

    #[test]
    fn unresolved_subject_projects_structured_shared_completion_actions() {
        let view_ref = "view:test/subject";
        let mut core = session_with_views(
            json!({ (view_ref): {
                "widget": "rows",
                "sources": {"default": {
                    "ref": "service:test/subject",
                    "params": {"thread": "@facet:selection.work.thread"}
                }}
            }}),
            json!([view_ref]),
        );
        let tile_id = core.active_view_set().unwrap().focused_tile;
        let instance = core.active_view_set().unwrap().tiles[&tile_id]
            .instance_key
            .clone();
        let source_set = core.active_view_set().unwrap().id;
        let selection_key =
            super::super::seat::selection_storage_key(source_set, "selection.work").unwrap();
        core.seat
            .append_facet(selection_key, json!({"thread": "T-current"}));
        core.selection_attachments.insert(
            instance.clone(),
            super::super::attachment::SelectionAttachment::RequiredSubject {
                input: "subject_tile_0".into(),
                facets: vec!["selection.work.thread".into()],
            },
        );

        let view = bound_view_vm_keyed(
            &core,
            &instance,
            RowLocalState {
                cursor: None,
                collapsed: None,
                timeline_folds: None,
                expanded_rows: None,
                collapsed_tree_rows: None,
                changed_rows: None,
            },
            view_ref,
        );
        let RyeosViewVm::RequiredSubject {
            input,
            facets,
            actions,
            ..
        } = view
        else {
            panic!("unresolved subject must use the structured shared VM")
        };
        assert_eq!(input, "subject_tile_0");
        assert_eq!(facets, vec!["selection.work.thread"]);
        assert!(actions.iter().any(|action| matches!(
            &action.intent,
            RyeosUiIntent::SupplyRequiredSubject { source_view_set_id, .. }
                if *source_view_set_id == source_set
        )));
        assert!(actions.iter().any(|action| matches!(
            &action.intent,
            RyeosUiIntent::FollowViewSetSelection { view_set_id, .. }
                if *view_set_id == source_set
        )));
        let commands = available_command_items_with_focus(&core, Some(&instance));
        assert!(commands.iter().any(|command| matches!(
            &command.intent,
            RyeosUiIntent::SupplyRequiredSubject { instance_key, source_view_set_id }
                if instance_key == &instance && *source_view_set_id == source_set
        )));
    }

    #[test]
    fn status_view_includes_notice_rows() {
        let session = session_with_surface(json!({
            "name": "ryeos-base",
            "tiles": ["view:ryeos/node/status"],
            "views": {
                "view:ryeos/node/status": {
                    "title": "Status",
                    "widget": "key_value",
                    "sources": { "default": { "ref": "service:node/status" } },
                    "projections": { "detail": ["version"] }
                }
            }
        }));
        let mut core = test_support_core(session);
        core.data.sources.insert(
            super::super::source_key::RyeosSourceInstanceKey::named(
                input_tile_key(&core),
                "default",
            )
            .encode(),
            json!({ "version": "0.1.0" }),
        );
        core.notice(
            "Queued behind active thread · 2 staged inputs.",
            RyeosTone::Accent,
        );

        let vm = build_view_model(&core);
        let Some(RyeosLayoutNodeVm::Tile {
            instance_key,
            title,
            view,
            ..
        }) = vm.view_set.as_ref().and_then(|set| set.root.as_ref())
        else {
            panic!("the status tile should render")
        };
        assert_eq!(instance_key, &input_tile_key(&core));
        assert_eq!(title, "Status");
        match view.as_ref() {
            RyeosViewVm::Rows { rows, .. } => {
                assert!(rows.iter().any(|row| row.primary == "version: 0.1.0"));
                let version = rows
                    .iter()
                    .find(|row| row.primary == "version: 0.1.0")
                    .unwrap();
                assert_eq!(version.kind.as_deref(), Some("detail"));
                assert_eq!(version.detail[0].field, "version");
                assert_eq!(version.detail[0].value, "0.1.0");
                assert!(version.intent.is_none());
                let notice = rows
                    .iter()
                    .find(|row| row.primary == "Queued behind active thread · 2 staged inputs.")
                    .expect("notice should be part of the status view");
                assert_eq!(notice.meta.as_deref(), Some("notice"));
                assert_eq!(notice.tone, RyeosTone::Accent);
                assert!(!notice.selected);
            }
            other => panic!("expected rows status view, got {other:?}"),
        }
    }

    fn session_with_views(views: serde_json::Value, tiles: serde_json::Value) -> RyeosCore {
        let session = session_with_surface(json!({
            "name": "ryeos-base",
            "tiles": tiles,
            "views": views,
        }));
        test_support_core(session)
    }

    #[test]
    fn projected_placement_action_cannot_cross_view_set_switch() {
        let mut core = session_with_views(
            json!({
                "view:test/one": { "widget": "rows" },
                "view:test/two": { "widget": "rows" }
            }),
            json!(["view:test/one", "view:test/two"]),
        );
        let producer = claim_fixture_producer(&mut core);
        settle_pending_prefix(&mut core, &producer);
        let source = core.active_view_set().unwrap().tile_ids()[0];
        let action = placement_intents(&core, source)
            .into_iter()
            .find(|action| matches!(&action.intent, RyeosUiIntent::MoveTileBeside { .. }))
            .expect("placement action");
        core.dispatch(RyeosEvent::Ui {
            event: RyeosUiEvent::Activate {
                intent: RyeosUiIntent::NewViewSet,
            },
        });
        settle_pending_prefix(&mut core, &producer);
        assert_eq!(core.active_surface().unwrap().view_sets().len(), 2);
        let before = core.export_layout_preferences().expect("layout snapshot");
        core.dispatch(RyeosEvent::Ui {
            event: RyeosUiEvent::Activate {
                intent: action.intent,
            },
        });
        assert_eq!(core.export_layout_preferences().unwrap(), before);
    }

    #[test]
    fn master_promotion_is_projected_for_and_applied_to_the_exact_tile() {
        let mut core = session_with_views(
            json!({
                "view:test/one": { "widget": "rows" },
                "view:test/two": { "widget": "rows" }
            }),
            json!(["view:test/one", "view:test/two"]),
        );
        let producer = claim_fixture_producer(&mut core);
        settle_pending_prefix(&mut core, &producer);
        let tiles = core.active_view_set().unwrap().tile_ids();
        assert!(
            placement_intents(&core, tiles[0])
                .into_iter()
                .all(|action| !matches!(action.intent, RyeosUiIntent::PromoteTileToMaster { .. })),
            "the current master must not advertise an action that demotes it"
        );
        let promoted = tiles[1];
        let action = placement_intents(&core, promoted)
            .into_iter()
            .find(|action| matches!(&action.intent, RyeosUiIntent::PromoteTileToMaster { .. }))
            .expect("master promotion action");
        core.dispatch(RyeosEvent::Ui {
            event: RyeosUiEvent::Activate {
                intent: action.intent,
            },
        });
        assert_eq!(core.active_view_set().unwrap().tile_ids()[0], tiles[0]);
        settle_pending_prefix(&mut core, &producer);
        assert_eq!(core.active_view_set().unwrap().tile_ids()[0], promoted);
    }

    #[test]
    fn grouped_tab_reorder_is_an_exact_projected_placement_action() {
        let mut core = test_support_core(session_with_surface(json!({
            "name": "Grouped",
            "views": {
                "view:test/one": { "widget": "rows" },
                "view:test/two": { "widget": "rows" }
            },
            "view_sets": [{"schema":2,"id":"work","title":"Work","root":{
                "type":"group","views":["view:test/one","view:test/two"],"active":0
            }}]
        })));
        let producer = claim_fixture_producer(&mut core);
        settle_pending_prefix(&mut core, &producer);
        let tiles = core.active_view_set().unwrap().tile_ids();
        let action = placement_intents(&core, tiles[1])
            .into_iter()
            .find(|action| action.label == "Move tab left")
            .expect("tab reorder action");
        core.dispatch(RyeosEvent::Ui {
            event: RyeosUiEvent::Activate {
                intent: action.intent,
            },
        });
        settle_pending_prefix(&mut core, &producer);
        let tabs = core
            .active_view_set()
            .unwrap()
            .root
            .as_ref()
            .and_then(|root| root.group_tabs(tiles[1]))
            .expect("grouped tabs");
        assert_eq!(tabs, [tiles[1], tiles[0]]);
    }

    /// The neutral base stays empty; Home observes the Assistant's work
    /// read-only and lands on its Overview.
    #[test]
    fn neutral_base_is_empty_and_home_observes_without_acting() {
        let surfaces = ryeos_engine::test_support::workspace_root()
            .join("bundles/ryeos-ui/.ryeos/surfaces/ryeos/ui");
        let home: serde_json::Value =
            serde_yaml::from_str(&std::fs::read_to_string(surfaces.join("base.yaml")).unwrap())
                .unwrap();
        assert_eq!(home["sources"], json!({}));
        assert_eq!(home["capabilities"]["sources"], json!([]));
        assert_eq!(home["capabilities"]["affordances"], json!([]));
        for key in ["tiles", "library", "affordances"] {
            assert_eq!(home[key], json!([]), "neutral {key}");
        }
        assert!(home.get("input").is_none());
        let observe: serde_json::Value = serde_yaml::from_str(
            &std::fs::read_to_string(surfaces.join("base-observe.yaml")).unwrap(),
        )
        .unwrap();
        assert_eq!(observe["extends"], "surface:ryeos/ui/assistant");
        let ceiling: Vec<&str> = observe["capabilities"]["sources"]
            .as_array()
            .expect("the observation Surface lists its sources")
            .iter()
            .map(|entry| entry.as_str().expect("a source is a string"))
            .collect();
        assert!(
            ceiling.iter().all(|entry| !entry.contains('*')),
            "the observation ceiling names exact services: {ceiling:?}"
        );
        for needed in [
            "ryeos.execute.service.node/status",
            "ryeos.execute.service.projects/list",
            "ryeos.execute.service.bundle/list",
            "ryeos.execute.service.scheduler/list",
            "ryeos.execute.service.worker-executions/approvals",
        ] {
            assert!(ceiling.contains(&needed), "ceiling lacks {needed}");
        }
        assert_eq!(observe["capabilities"]["affordances"], json!([]));
        assert_eq!(observe["view_sets"][0], "view_set:ryeos/ui/home-overview");
        let landing: serde_json::Value = serde_yaml::from_str(
            &std::fs::read_to_string(
                surfaces.join("../../../view_sets/ryeos/ui/home-overview.yaml"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(landing["id"], "overview");
    }

    #[test]
    fn neutral_chrome_reports_transport_without_claiming_node_health() {
        let mut core = RyeosCore::default();
        assert!(core.data.dimension.is_none());
        assert_eq!(health_label(&core), "connected");
        assert_eq!(tone_for_health(&health_label(&core)), RyeosTone::Good);
        for (freshness, expected) in [
            (RyeosTransportFreshness::Connecting, "connecting"),
            (RyeosTransportFreshness::Reconnecting, "reconnecting"),
            (
                RyeosTransportFreshness::GapResnapshotRequired,
                "resynchronization required",
            ),
            (
                RyeosTransportFreshness::ExpiredOrRevoked,
                "session expired or revoked",
            ),
        ] {
            core.runtime
                .transport
                .channels
                .get_mut(&RyeosTransportChannel::Session)
                .unwrap()
                .freshness = freshness;
            assert_eq!(health_label(&core), expected);
        }
    }

    #[test]
    fn quiet_status_line_does_not_repeat_root_context_or_execution_counters() {
        let core = RyeosCore::default();
        let healthy = RyeosChromeVm {
            title: "RyeOS".into(),
            subtitle: String::new(),
            health_label: "healthy".into(),
            health_tone: RyeosTone::Good,
        };
        assert!(status_bar_vm(&healthy, &core).segments.is_empty());

        let interrupted = RyeosChromeVm {
            health_label: "connection interrupted".into(),
            health_tone: RyeosTone::Warn,
            ..healthy
        };
        let status = status_bar_vm(&interrupted, &core);
        assert!(status.segments.is_empty());
    }

    #[test]
    fn document_widget_projects_bounded_source_fields() {
        let view_ref = "view:test/document";
        let mut core = session_with_views(
            json!({
                (view_ref): {
                    "widget": "document",
                    "sources": { "default": { "ref": "service:test/read" } },
                    "projections": {
                        "path": "result.path",
                        "content": "result.body",
                        "truncated": "result.bounded"
                    }
                }
            }),
            json!([view_ref]),
        );
        let tile_id = core.active_surface_view_sets().unwrap()[0].tile_ids()[0];
        core.data.sources.insert(
            tile_default_source_key(&core, tile_id),
            json!({ "result": { "path": "src/main.rs", "body": "fn main() {}", "bounded": true } }),
        );

        let RyeosViewVm::Document {
            path,
            content,
            truncated,
            ..
        } = bound_view_vm(&core, tile_id, view_ref)
        else {
            panic!("document source should project as a document primitive")
        };
        assert_eq!(path, "src/main.rs");
        assert_eq!(content, "fn main() {}");
        assert!(truncated);
    }

    #[test]
    fn rows_use_authored_secondary_projection_without_dumping_missing_fields() {
        let mut core = session_with_views(
            json!({"view:test/rows": {
                "widget":"rows", "sources":{"default":{"ref":"service:test/read","collection":"rows"}},
                "projections":{"primary":"title","secondary":"detail","glyph":"icon"}
            }}),
            json!(["view:test/rows"]),
        );
        let key = tile_default_source_key(
            &core,
            core.active_surface_view_sets().unwrap()[0].focused_tile,
        );
        core.data.sources.insert(
            key,
            json!({"rows":[
                {"title":"Project","detail":"Current snapshot","icon":"◇"}, {"title":"No detail"}
            ]}),
        );
        let vm = build_view_model(&core);
        let RyeosLayoutNodeVm::Tile { view, .. } =
            vm.view_set.as_ref().unwrap().root.clone().unwrap()
        else {
            panic!("tile");
        };
        let RyeosViewVm::Rows { rows, .. } = *view else {
            panic!("rows");
        };
        assert_eq!(rows[0].secondary.as_deref(), Some("Current snapshot"));
        assert_eq!(rows[1].secondary, None);
        assert_eq!(rows[0].glyph.as_deref(), Some("◇"));
        assert_eq!(rows[1].glyph, None);
    }

    fn step_sets() -> Vec<crate::view_set::ViewSet> {
        let presentation = crate::ids::PresentationId::try_new("step-fixture").unwrap();
        let surface = crate::ids::SurfaceInstanceId::try_new("step-surface").unwrap();
        // Three steps of one sequence with an unrelated set between them: the
        // Surface's list order is the step order, and other sets are skipped.
        [
            ("welcome", Some("onboarding")),
            ("other", None),
            ("key", Some("onboarding")),
            ("node", Some("onboarding")),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (id, sequence))| {
            let mut seed = json!({"schema": 2, "id": id, "title": id, "root": {
                "type": "group", "views": ["view:test/step"], "active": 0
            }});
            if let Some(sequence) = sequence {
                seed["sequence"] = json!(sequence);
            }
            let spec: crate::surface::view_sets::ViewSetSeedSpec =
                serde_json::from_value(seed).unwrap();
            let mut set = spec
                .instantiate(
                    &crate::surface::TilingSpec::default(),
                    &presentation,
                    &surface,
                )
                .unwrap();
            set.id = crate::ids::ViewSetId::new(index as u64 + 1);
            // The test-only seed helper builds the tree; the mounted set takes
            // its sequence from the seed as the production mount does.
            set.sequence = sequence.map(str::to_owned);
            set
        })
        .collect()
    }

    #[test]
    fn a_step_knows_its_place_in_its_sequence() {
        let sets = step_sets();
        let first = step_of(&sets, &sets[0]).expect("welcome is a step");
        assert_eq!((first.index, first.total), (0, 3));
        assert!(!first.can_back && first.can_forward);
        assert_eq!(first.position(), "01 / 03");
        let last = step_of(&sets, &sets[3]).expect("node is a step");
        assert_eq!(
            (last.index, last.total, last.position().as_str()),
            (2, 3, "03 / 03")
        );
        assert!(last.can_back && !last.can_forward);
        assert_eq!(
            step_of(&sets, &sets[1]),
            None,
            "a set with no sequence is no step"
        );
    }

    #[test]
    fn the_step_entry_token_changes_only_when_the_active_step_changes() {
        let sets = step_sets();
        let entered = step_of(&sets, &sets[0]).unwrap().entry_token;
        // A redraw builds the step again from the same state.
        assert_eq!(step_of(&sets, &sets[0]).unwrap().entry_token, entered);
        // Re-selecting the step that is already active leaves it active.
        let reselected = sets
            .iter()
            .find(|set| set.id == sets[0].id)
            .expect("the active step");
        assert_eq!(step_of(&sets, reselected).unwrap().entry_token, entered);
        // Moving to the next step is a new entry.
        let next = step_neighbour(&sets, &sets[0], true).unwrap();
        let next = sets.iter().find(|set| set.id == next).unwrap();
        assert_ne!(step_of(&sets, next).unwrap().entry_token, entered);
    }

    #[test]
    fn stepping_moves_within_the_sequence_and_stops_at_its_ends() {
        let sets = step_sets();
        let id = |index: usize| Some(sets[index].id);
        assert_eq!(
            step_neighbour(&sets, &sets[0], true),
            id(2),
            "the unrelated set is skipped"
        );
        assert_eq!(step_neighbour(&sets, &sets[2], true), id(3));
        assert_eq!(step_neighbour(&sets, &sets[2], false), id(0));
        assert_eq!(step_neighbour(&sets, &sets[0], false), None);
        assert_eq!(step_neighbour(&sets, &sets[3], true), None);
        assert_eq!(step_neighbour(&sets, &sets[1], true), None);
    }

    #[test]
    fn authored_supplement_projects_static_material_without_creating_actions() {
        let core = session_with_views(
            json!({"view:test/detail": {
                "widget":"rows", "body":{
                    "supplement":{"frame_label":"Detail", "excerpt":[{"field":"1","value":"<script>not markup</script>"}]}
                }
            }}),
            json!(["view:test/detail"]),
        );
        let instance = core.active_surface_view_sets().unwrap()[0].tiles
            [&core.active_surface_view_sets().unwrap()[0].focused_tile]
            .instance_key
            .clone();
        let supplement = view_supplement(&core, &instance, "view:test/detail").unwrap();
        assert_eq!(supplement.excerpt[0].value, "<script>not markup</script>");
    }

    /// The focused tile's title in the active view set.
    fn focused_tile_title(core: &RyeosCore) -> String {
        core.active_view_set()
            .and_then(|set| set.tiles.get(&set.focused_tile))
            .map(|tile| tile_title(core, tile))
            .unwrap_or_default()
    }

    #[test]
    fn tile_title_prefers_authored_name_over_ref_tail() {
        let core = session_with_views(
            json!({ "view:ryeos/programs/list": { "widget": "rows", "name": "Programs" } }),
            json!(["view:ryeos/programs/list"]),
        );
        // Authored name wins over the ref tail ("list").
        assert_eq!(focused_tile_title(&core), "Programs");
    }

    #[test]
    fn tile_title_reports_untitled_when_authored_name_absent_or_blank() {
        let absent = session_with_views(
            json!({ "view:ryeos/programs/list": { "widget": "rows" } }),
            json!(["view:ryeos/programs/list"]),
        );
        assert_eq!(focused_tile_title(&absent), "Untitled view");

        let blank = session_with_views(
            json!({ "view:ryeos/programs/list": { "widget": "rows", "name": "  " } }),
            json!(["view:ryeos/programs/list"]),
        );
        assert_eq!(focused_tile_title(&blank), "Untitled view");
    }

    #[test]
    fn ordinary_mounted_views_use_authored_labels_without_reference_prettification() {
        let core = session_with_views(
            json!({
                "view:ryeos/programs/list": { "widget": "rows", "name": "programs-slug", "title": "Programs", "description": "the program list" },
                "view:ryeos/x/raw": { "widget": "rows" }
            }),
            json!(["view:ryeos/programs/list", "view:ryeos/x/raw"]),
        );
        let tiles: Vec<_> = core.active_view_set().unwrap().tiles.values().collect();
        assert_eq!(tiles.len(), 2);
        let named = tiles
            .iter()
            .find(|tile| tile.view.view_ref == "view:ryeos/programs/list")
            .unwrap();
        let unnamed = tiles
            .iter()
            .find(|tile| tile.view.view_ref == "view:ryeos/x/raw")
            .unwrap();
        assert_ne!(named.instance_key, unnamed.instance_key);
        assert_eq!(
            view_title(&core, &named.instance_key, &named.view.view_ref),
            "Programs"
        );
        assert_eq!(
            view_title(&core, &unnamed.instance_key, &unnamed.view.view_ref),
            "Untitled view"
        );
        assert_eq!(tile_title(&core, named), "Programs");
        assert_eq!(tile_title(&core, unnamed), "Untitled view");
    }

    #[test]
    fn surface_style_border_flows_into_presentation_chrome() {
        let session = session_with_surface(json!({
            "name": "ryeos-base",
            "style": { "border": "thick" }
        }));
        let core = test_support_core(session);
        let vm = build_view_model(&core);
        assert_eq!(vm.presentation.chrome.border, "thick");

        // Without an active Surface there is no origin to inherit chrome from.
        let empty = RyeosCore::default();
        let default_vm = build_view_model(&empty);
        assert_eq!(default_vm.presentation.chrome.border, "thin");
        let undeclared = test_support_core(session_with_surface(json!({"name":"No style"})));
        assert_eq!(
            build_view_model(&undeclared).presentation.chrome.border,
            "thin"
        );
    }

    #[test]
    fn surface_style_view_set_tabs_reaches_top_bar_visibility() {
        let yaml_surface =
            |yaml: &str| -> serde_json::Value { serde_yaml::from_str(yaml).unwrap() };
        let with_tabs = test_support_core(session_with_surface(yaml_surface(
            "name: Tabs\nstyle:\n  view_set_tabs: true\n",
        )));
        assert!(
            build_view_model(&with_tabs)
                .presentation
                .chrome
                .top_bar
                .visible
        );

        let without_tabs = test_support_core(session_with_surface(yaml_surface(
            "name: No tabs\nstyle:\n  border: thick\n",
        )));
        assert!(
            !build_view_model(&without_tabs)
                .presentation
                .chrome
                .top_bar
                .visible
        );
    }

    fn core_with_surface_yaml(yaml: &str) -> RyeosCore {
        test_support_core(session_with_surface(serde_yaml::from_str(yaml).unwrap()))
    }

    #[test]
    fn surface_chip_mark_and_authorship_reach_the_session_surfaces() {
        let key = build_view_model(&core_with_surface_yaml("name: Node\nchip:\n  mark: key\n"));
        assert_eq!(key.session.surfaces[0].chip.mark, RyeosChipMarkVm::Key);
        assert!(!key.session.surfaces[0].chip.authored_in_project);

        let plain = build_view_model(&core_with_surface_yaml("name: Plain\n"));
        assert_eq!(
            plain.session.surfaces[0].chip.mark,
            RyeosChipMarkVm::Initial
        );

        let authored = build_view_model(&core_with_surface_yaml(
            "name: Mine\nauthorship:\n  space: project\n  trust_class: untrusted_project\n",
        ));
        assert!(authored.session.surfaces[0].chip.authored_in_project);
    }

    #[test]
    fn surface_style_edges_reach_the_switcher_and_status_bar() {
        let defaults = build_view_model(&core_with_surface_yaml("name: Plain\n"));
        assert_eq!(
            defaults.presentation.chrome.switcher.edge,
            RyeosEdgeVm::Left
        );
        assert_eq!(
            defaults.presentation.chrome.status_bar.edge,
            RyeosEdgeVm::Bottom
        );

        let moved = build_view_model(&core_with_surface_yaml(
            "name: Moved\nstyle:\n  switcher: right\n  status_bar: top\n",
        ));
        assert_eq!(moved.presentation.chrome.switcher.edge, RyeosEdgeVm::Right);
        assert_eq!(moved.presentation.chrome.status_bar.edge, RyeosEdgeVm::Top);

        let hidden = build_view_model(&core_with_surface_yaml(
            "name: Hidden\nstyle:\n  switcher: hidden\n  status_bar: hidden\n",
        ));
        assert_eq!(
            hidden.presentation.chrome.switcher.edge,
            RyeosEdgeVm::Hidden
        );
        assert_eq!(
            hidden.presentation.chrome.status_bar.edge,
            RyeosEdgeVm::Hidden
        );
    }

    #[test]
    fn the_bar_toggle_hides_a_status_bar_but_never_reveals_a_hidden_one() {
        let mut shown = core_with_surface_yaml("name: Plain\n");
        shown.ui.bottom_status_visible = true;
        assert!(
            build_view_model(&shown)
                .presentation
                .chrome
                .status_bar
                .visible
        );
        shown.ui.bottom_status_visible = false;
        assert!(
            !build_view_model(&shown)
                .presentation
                .chrome
                .status_bar
                .visible
        );

        let mut hidden = core_with_surface_yaml("name: Hidden\nstyle:\n  status_bar: hidden\n");
        hidden.ui.bottom_status_visible = true;
        assert!(
            !build_view_model(&hidden)
                .presentation
                .chrome
                .status_bar
                .visible
        );
    }

    #[test]
    fn surface_style_add_tab_reaches_the_top_bar() {
        let declared_off = build_view_model(&core_with_surface_yaml(
            "name: No add\nstyle:\n  add_tab: false\n",
        ));
        assert!(!declared_off.presentation.chrome.top_bar.add_tab);

        let undeclared = build_view_model(&core_with_surface_yaml("name: Plain\n"));
        assert!(undeclared.presentation.chrome.top_bar.add_tab);
    }

    fn overlay_row(id: &str, keys: &str) -> RyeosOverlayRowVm {
        RyeosOverlayRowVm {
            id: id.to_string(),
            title: id.to_string(),
            where_: "here".to_string(),
            tone: RyeosTone::Neutral,
            since_ms: 0,
            actions: vec![RyeosOverlayActionVm {
                keys: keys.to_string(),
                word: "do".to_string(),
                intent: RyeosUiIntent::ToggleBottomStatusBar,
            }],
        }
    }

    fn core_with_overlay_rows() -> RyeosCore {
        let mut core = core_with_surface_yaml("name: Plain\n");
        core.ui.overlay.needs_you = vec![overlay_row("ask", "a")];
        core.ui.overlay.running = vec![overlay_row("run", "x")];
        core
    }

    fn overlay_of(core: &RyeosCore) -> RyeosOverlayVm {
        build_view_model(core).overlay
    }

    #[test]
    fn overlay_toggle_selection_and_navigation_work_over_fixture_rows() {
        let mut core = core_with_overlay_rows();
        assert!(!overlay_of(&core).open);
        core.dispatch_ui(RyeosUiEvent::ToggleOverlay);
        let open = overlay_of(&core);
        assert!(open.open);
        assert_eq!(open.selected, Some(0));
        assert_eq!(open.key_hints.len(), 4);

        core.dispatch_ui(RyeosUiEvent::MoveOverlay { delta: 1 });
        assert_eq!(overlay_of(&core).selected, Some(1));
        core.dispatch_ui(RyeosUiEvent::MoveOverlay { delta: 5 });
        assert_eq!(overlay_of(&core).selected, Some(1));
        core.dispatch_ui(RyeosUiEvent::MoveOverlay { delta: -9 });
        assert_eq!(overlay_of(&core).selected, Some(0));

        core.dispatch_ui(RyeosUiEvent::ToggleOverlay);
        let closed = overlay_of(&core);
        assert!(!closed.open);
        assert_eq!(closed.selected, None);
    }

    #[test]
    fn an_empty_overlay_opens_with_nothing_selected_and_ignores_movement() {
        let mut core = core_with_surface_yaml("name: Plain\n");
        core.dispatch_ui(RyeosUiEvent::ToggleOverlay);
        core.dispatch_ui(RyeosUiEvent::MoveOverlay { delta: 1 });
        let overlay = overlay_of(&core);
        assert!(overlay.open);
        assert_eq!(overlay.selected, None);
        assert!(core.dispatch_ui(RyeosUiEvent::ActivateOverlay).is_empty());
    }

    #[test]
    fn escape_closes_the_overlay_and_changes_nothing_else() {
        let mut core = core_with_overlay_rows();
        core.dispatch_ui(RyeosUiEvent::ToggleOverlay);
        let before = build_view_model(&core);
        let command = ryeos_key_command(
            RyeosKeyEvent {
                key: RyeosKey::Escape,
                modifiers: RyeosKeyModifiers::default(),
            },
            core.key_context(),
        );
        core.apply_key_command(command);
        let mut after = build_view_model(&core);
        assert!(!after.overlay.open);
        after.overlay.open = true;
        after.overlay.selected = before.overlay.selected;
        after.generation = before.generation;
        assert_eq!(after, before);
    }

    #[test]
    fn activating_a_row_dispatches_its_intent_and_closes_the_overlay() {
        for event in [
            RyeosUiEvent::ActivateOverlay,
            RyeosUiEvent::ActivateOverlayKey { ch: 'a' },
        ] {
            let mut core = core_with_overlay_rows();
            core.dispatch_ui(RyeosUiEvent::ToggleOverlay);
            assert!(core.ui.bottom_status_visible);
            core.dispatch_ui(event);
            assert!(!core.ui.bottom_status_visible, "the row's intent ran");
            assert!(!overlay_of(&core).open);
        }
        let mut core = core_with_overlay_rows();
        core.dispatch_ui(RyeosUiEvent::ToggleOverlay);
        core.dispatch_ui(RyeosUiEvent::ActivateOverlayKey { ch: 'z' });
        assert!(overlay_of(&core).open, "no action has that key");
    }

    #[test]
    fn a_row_intent_dispatched_by_the_client_closes_the_overlay() {
        let mut core = core_with_overlay_rows();
        core.dispatch_ui(RyeosUiEvent::ToggleOverlay);
        core.dispatch_ui(RyeosUiEvent::Activate {
            intent: RyeosUiIntent::ToggleBottomStatusBar,
        });
        assert!(!overlay_of(&core).open);
    }

    #[test]
    fn selecting_a_surface_card_closes_the_overlay() {
        let mut core = core_with_overlay_rows();
        core.dispatch_ui(RyeosUiEvent::ToggleOverlay);
        let select = build_view_model(&core).session.surfaces[0]
            .select_intent
            .clone();
        core.dispatch_ui(RyeosUiEvent::Activate { intent: select });
        assert!(!overlay_of(&core).open);
    }

    #[test]
    fn an_unrelated_intent_leaves_the_overlay_open() {
        let mut core = core_with_overlay_rows();
        core.dispatch_ui(RyeosUiEvent::ToggleOverlay);
        core.dispatch_ui(RyeosUiEvent::Activate {
            intent: RyeosUiIntent::ToggleTopStatusBar,
        });
        assert!(overlay_of(&core).open);
    }

    #[test]
    fn the_overlay_key_opens_over_a_surface_that_hides_every_edge() {
        let mut core = core_with_surface_yaml(
            "name: Bare\nstyle:\n  switcher: hidden\n  status_bar: hidden\n  add_tab: false\n",
        );
        let vm = build_view_model(&core);
        assert_eq!(vm.presentation.chrome.switcher.edge, RyeosEdgeVm::Hidden);
        assert_eq!(vm.presentation.chrome.status_bar.edge, RyeosEdgeVm::Hidden);
        assert!(!vm.presentation.chrome.top_bar.add_tab);
        let alt_o = RyeosKeyEvent {
            key: RyeosKey::Char('o'),
            modifiers: RyeosKeyModifiers {
                alt: true,
                ..Default::default()
            },
        };
        let command = ryeos_key_command(alt_o, core.key_context());
        core.apply_key_command(command);
        assert!(overlay_of(&core).open);
    }

    fn attention_fixture() -> crate::ui::dto::RyeosAttentionDto {
        serde_json::from_value(json!({
            "schema_version": "ryeos.ui.attention.v3",
            "attention": [
                {"id": "approval:A", "kind": "approval", "title": "Approval requested",
                 "tone": "warn", "state": "pending", "since_ms": 10,
                 "project_root": "/work/alpha",
                 "subject": {"chain_root_id": "c-a", "thread_id": "t-a"},
                 "actions": {"open": true, "accept": true, "decline": true,
                             "acknowledge": false}},
                {"id": "failed_run:F", "kind": "failed_run", "title": "Run failed",
                 "tone": "danger", "state": "failed", "since_ms": 20,
                 "project_root": null,
                 "subject": {"chain_root_id": "c-f", "thread_id": "t-f"},
                 "actions": {"open": true, "acknowledge": true}}
            ],
            "counts": {
                "total": 5, "by_kind": [],
                "by_project": [
                    {"project_root": null, "count": 2},
                    {"project_root": "/work/alpha", "count": 3}
                ],
                "chains": ["c-a", "c-f"], "chains_truncated": false
            },
            "running": {
                "count": 4, "label": "running", "tone": "accent",
                "by_project": [{"project_root": "/work/alpha", "count": 4}],
                "chains": ["c-run"], "chains_truncated": false,
                "items": [
                    {"id": "running:t-run", "title": "directive:x", "tone": "accent",
                     "state": "running", "since_ms": 5, "project_root": "/work/alpha",
                     "subject": {"chain_root_id": "c-run", "thread_id": "t-run"}}
                ]
            }
        }))
        .unwrap()
    }

    fn core_with_attention() -> RyeosCore {
        let mut core = core_with_surface_yaml("name: Plain\n");
        core.data.attention = Some(attention_fixture());
        core.rebuild_overlay_rows();
        core
    }

    fn set_surface_project(core: &mut RyeosCore, project: Option<&str>) {
        let id = core
            .active_surface()
            .unwrap()
            .binding()
            .binding_attachment_id
            .clone();
        core.binding_attachments
            .get_mut(&id)
            .unwrap()
            .descriptor
            .project_path = project.map(str::to_string);
    }

    #[test]
    fn a_projectless_surface_takes_the_attention_totals() {
        let mut core = core_with_attention();
        set_surface_project(&mut core, None);
        let surface = &build_view_model(&core).session.surfaces[0];
        assert_eq!(surface.needs_you, Some(5));
        assert_eq!(surface.running, Some(4));
    }

    #[test]
    fn a_project_surface_takes_its_projects_entry_and_zero_when_unlisted() {
        let mut core = core_with_attention();
        set_surface_project(&mut core, Some("/work/alpha"));
        let surface = &build_view_model(&core).session.surfaces[0];
        assert_eq!(surface.needs_you, Some(3));
        assert_eq!(surface.running, Some(4));
        set_surface_project(&mut core, Some("/work/beta"));
        let surface = &build_view_model(&core).session.surfaces[0];
        assert_eq!(surface.needs_you, Some(0));
        assert_eq!(surface.running, Some(0));
    }

    #[test]
    fn unavailable_attention_leaves_every_count_and_flag_unset() {
        let core = core_with_surface_yaml("name: Plain\n");
        let vm = build_view_model(&core);
        assert_eq!(vm.session.surfaces[0].needs_you, None);
        assert_eq!(vm.session.surfaces[0].running, None);
        assert!(
            vm.presentation
                .chrome
                .top_bar
                .tabs
                .iter()
                .all(|tab| tab.needs_you.is_none() && tab.running.is_none())
        );
        assert_eq!(vm.overlay.needs_you_count, None);
        assert!(vm.overlay.needs_you.is_empty());
    }

    #[test]
    fn a_tab_flags_work_found_in_the_daemons_chain_lists() {
        let mut core = core_with_attention();
        let tab_id = build_view_model(&core).presentation.chrome.top_bar.tabs[0].view_set_id;
        let flags = |core: &RyeosCore| {
            let tab = &build_view_model(core).presentation.chrome.top_bar.tabs[0];
            (tab.needs_you, tab.running)
        };
        assert_eq!(flags(&core), (None, None), "no selected work, no claim");

        core.retained_work_selections
            .insert(tab_id, json!({"thread": "t-a", "chain_root": "c-a"}));
        assert_eq!(flags(&core), (Some(true), Some(false)));
        core.retained_work_selections
            .insert(tab_id, json!({"thread": "t-run", "chain_root": "c-run"}));
        assert_eq!(flags(&core), (Some(false), Some(true)));
        core.retained_work_selections
            .insert(tab_id, json!({"thread": "t-x", "chain_root": "c-none"}));
        assert_eq!(flags(&core), (Some(false), Some(false)));

        core.data
            .attention
            .as_mut()
            .unwrap()
            .counts
            .chains_truncated = true;
        assert_eq!(
            flags(&core),
            (None, Some(false)),
            "a truncated list makes no claim"
        );
    }

    #[test]
    fn overlay_rows_come_from_the_retained_response() {
        let mut core = core_with_attention();
        let overlay = overlay_of(&core);
        assert_eq!(overlay.needs_you_count, Some(5));
        assert_eq!(overlay.running_count, Some(4));
        assert_eq!(overlay.needs_you.len(), 2);
        assert_eq!(overlay.running.len(), 1);
        let approval = &overlay.needs_you[0];
        assert_eq!(approval.title, "Approval requested");
        assert_eq!(approval.tone, RyeosTone::Warn);
        assert_eq!(approval.since_ms, 10);
        assert_eq!(
            approval.where_, "alpha",
            "no registered project: the path tail"
        );
        let actions = |row: &RyeosOverlayRowVm| {
            row.actions
                .iter()
                .map(|action| (action.keys.clone(), action.word.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            actions(approval),
            [("enter".to_string(), "open".to_string())]
        );
        let failed = &overlay.needs_you[1];
        assert_eq!(failed.where_, "this node");
        assert_eq!(
            actions(failed),
            [
                ("enter".to_string(), "open".to_string()),
                ("a".to_string(), "acknowledge".to_string())
            ]
        );
        assert_eq!(
            failed.actions[1].intent,
            RyeosUiIntent::AcknowledgeAttentionItem {
                item_id: "failed_run:F".to_string()
            }
        );
        assert_eq!(
            overlay.running[0].actions[0].intent,
            RyeosUiIntent::OpenAttentionItem {
                chain_root_id: "c-run".to_string()
            }
        );

        core.data.projects = Some(
            serde_json::from_value(json!({
                "version": 1,
                "projects": [{"project_key": "p1", "name": "Alpha", "root": "/work/alpha"}]
            }))
            .unwrap(),
        );
        core.rebuild_overlay_rows();
        assert_eq!(overlay_of(&core).needs_you[0].where_, "Alpha");
    }

    /// A fact that arrives after a run closed is drawn by the run's own
    /// project, whichever project the open surface is on; a run with no
    /// project reads "this node" in the running list. The terminal draws the
    /// same overlay rows as the web client.
    #[test]
    fn a_late_fact_is_drawn_under_its_own_project_not_the_open_one() {
        let mut core = core_with_attention();
        set_surface_project(&mut core, Some("/work/beta"));
        core.data.projects = Some(
            serde_json::from_value(json!({
                "version": 1,
                "projects": [
                    {"project_key": "p1", "name": "Alpha", "root": "/work/alpha"},
                    {"project_key": "p2", "name": "Beta", "root": "/work/beta"}
                ]
            }))
            .unwrap(),
        );
        let mut late = attention_fixture();
        late.items.truncate(0);
        late.items.extend(
            serde_json::from_value::<Vec<crate::ui::dto::RyeosAttentionItemDto>>(json!([
                {"id": "failed_run:late", "kind": "failed_run", "title": "Run failed",
                 "tone": "danger", "state": "failed", "since_ms": 30,
                 "project_root": "/work/alpha",
                 "subject": {"chain_root_id": "c-late", "thread_id": "t-late"},
                 "actions": {"open": true, "acknowledge": true}}
            ]))
            .unwrap(),
        );
        late.running.items = serde_json::from_value(json!([
            {"id": "running:t-none", "title": "directive:y", "tone": "accent",
             "state": "running", "since_ms": 6, "project_root": null,
             "subject": {"chain_root_id": "c-none", "thread_id": "t-none"}}
        ]))
        .unwrap();
        core.data.attention = Some(late);
        core.rebuild_overlay_rows();
        let overlay = overlay_of(&core);
        assert_eq!(overlay.needs_you.len(), 1);
        assert_eq!(overlay.needs_you[0].where_, "Alpha");
        assert_eq!(overlay.running.len(), 1);
        assert_eq!(overlay.running[0].where_, "this node");
        assert!(
            overlay
                .needs_you
                .iter()
                .chain(overlay.running.iter())
                .all(|row| row.where_ != "Beta"),
            "nothing is drawn under the open project"
        );
    }

    /// The server's late item for a projectless closed thread carries no
    /// project (a needs-you row, not a running one): both clients draw it under
    /// "this node", never under the open project.
    #[test]
    fn a_late_item_with_no_project_is_drawn_under_this_node_not_the_open_project() {
        let mut core = core_with_attention();
        set_surface_project(&mut core, Some("/work/alpha"));
        let mut late = attention_fixture();
        late.items = serde_json::from_value(json!([
            {"id": "candidate:late", "kind": "candidate", "title": "Candidate ready",
             "tone": "accent", "state": "retained_for_review", "since_ms": 30,
             "project_root": null,
             "subject": {"chain_root_id": "c-bare", "thread_id": "t-bare"},
             "actions": {"open": true, "acknowledge": true}}
        ]))
        .unwrap();
        late.running.items.clear();
        core.data.attention = Some(late);
        core.rebuild_overlay_rows();
        let overlay = overlay_of(&core);
        assert_eq!(overlay.needs_you.len(), 1);
        assert_eq!(overlay.needs_you[0].where_, "this node");
    }

    #[test]
    fn the_overlay_selection_stays_valid_when_the_rows_change() {
        let mut core = core_with_attention();
        core.dispatch_ui(RyeosUiEvent::ToggleOverlay);
        core.dispatch_ui(RyeosUiEvent::MoveOverlay { delta: 2 });
        assert_eq!(overlay_of(&core).selected, Some(2));

        let mut shorter = attention_fixture();
        shorter.items.truncate(1);
        shorter.running.items.clear();
        core.data.attention = Some(shorter);
        core.rebuild_overlay_rows();
        assert_eq!(
            overlay_of(&core).selected,
            Some(0),
            "clamped onto the last row"
        );

        let mut none = attention_fixture();
        none.items.clear();
        none.running.items.clear();
        core.data.attention = Some(none);
        core.rebuild_overlay_rows();
        let overlay = overlay_of(&core);
        assert!(overlay.open);
        assert_eq!(overlay.selected, None);

        core.data.attention = Some(attention_fixture());
        core.rebuild_overlay_rows();
        assert_eq!(
            overlay_of(&core).selected,
            Some(0),
            "rows arrived under an open sheet"
        );
    }

    #[test]
    fn attention_going_unavailable_empties_the_overlay() {
        let mut core = core_with_attention();
        core.data.attention = None;
        core.rebuild_overlay_rows();
        let overlay = overlay_of(&core);
        assert!(overlay.needs_you.is_empty() && overlay.running.is_empty());
        assert_eq!(
            (overlay.needs_you_count, overlay.running_count),
            (None, None)
        );
    }

    #[test]
    fn opening_work_that_is_open_nowhere_says_so_and_changes_nothing_else() {
        let mut core = core_with_attention();
        let before = build_view_model(&core).session.surfaces[0].active;
        let effects = core.dispatch_intent(RyeosUiIntent::OpenAttentionItem {
            chain_root_id: "c-nowhere".to_string(),
        });
        assert!(effects.is_empty());
        assert_eq!(build_view_model(&core).session.surfaces[0].active, before);
        assert!(
            core.ui
                .notices
                .iter()
                .any(|notice| notice.message.contains("not open in this session"))
        );
    }

    #[test]
    fn opening_work_held_by_a_view_set_brings_that_view_set_forward() {
        let mut core = core_with_attention();
        let tab_id = build_view_model(&core).presentation.chrome.top_bar.tabs[0].view_set_id;
        core.retained_work_selections
            .insert(tab_id, json!({"thread": "t-a", "chain_root": "c-a"}));
        core.dispatch_intent(RyeosUiIntent::OpenAttentionItem {
            chain_root_id: "c-a".to_string(),
        });
        assert_eq!(core.active_view_set().map(|set| set.id), Some(tab_id));
        assert!(
            !core
                .ui
                .notices
                .iter()
                .any(|notice| notice.message.contains("not open in this session")),
            "found work raises no such notice"
        );
    }

    #[test]
    fn acknowledging_with_no_acknowledge_affordance_mounted_says_so() {
        let mut core = core_with_attention();
        let effects = core.dispatch_intent(RyeosUiIntent::AcknowledgeAttentionItem {
            item_id: "failed_run:F".to_string(),
        });
        assert!(effects.is_empty());
        assert!(
            core.ui
                .notices
                .iter()
                .any(|notice| notice.message.contains("Attention panel"))
        );
    }

    #[test]
    fn actual_threads_list_binding_projects_a_table() {
        use crate::ui::content::{ViewBinding, project_table, table_columns};
        let binding: ViewBinding = serde_yaml::from_str(include_str!(
            "../../../../../bundles/ryeos-ui/.ryeos/views/ryeos/threads/list.yaml"
        ))
        .unwrap();
        assert_eq!(binding.widget, "table");
        // The watch dashboard sources the core thread listing, active-first
        // (sort: watch), before the limit.
        let source = binding
            .source("default")
            .expect("threads list has a default source");
        assert_eq!(source.item_ref, "service:threads/list");
        assert_eq!(source.params["limit"], 200);
        assert_eq!(source.params["sort"], "watch");
        assert_eq!(
            source
                .collection
                .as_ref()
                .and_then(crate::ui::content::CollectionBinding::as_plain),
            Some("rows")
        );
        let columns = table_columns(&binding);
        assert_eq!(
            columns.iter().map(|c| c.label.as_str()).collect::<Vec<_>>(),
            ["thread", "kind", "item", "project", "status", "created"]
        );
        let rows = project_table(
            &binding,
            &json!({ "schema": "ryeos.read.threads.list/v1", "coverage": { "state": "observed", "reason": "projection_locator_not_exhaustive" }, "rows": [
                { "thread_id": "T-ab", "kind": "directive", "item_ref": "directive:ops/base", "status": "running", "requested_by": "fp:claude", "created_at": "2026-06-29T00:00:00Z", "follow": { "display_state": "resume_queued" } },
                { "thread_id": "T-cd", "kind": "graph", "item_ref": "directive:ops/scan", "status": "failed",  "requested_by": "fp:amp", "created_at": "2026-06-28T00:00:00Z" }
            ]}),
            &columns,
            0,
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0].cells,
            [
                "T-ab",
                "directive",
                "base",
                "node",
                "running",
                "00:00 · 29 Jun"
            ]
        );
        // Tone reuses the shared status→tone block the rows widget would.
        assert_eq!(rows[0].tone.as_deref(), Some("accent"));
        assert_eq!(rows[1].tone.as_deref(), Some("danger"));
        // The raw record is preserved for affordance interpolation.
        assert_eq!(rows[0].raw["thread_id"], "T-ab");
    }

    #[test]
    fn actual_node_usage_binding_projects_totals_chains_and_coverage() {
        use crate::ui::content::{ViewBinding, project_section};
        let binding: ViewBinding = serde_yaml::from_str(include_str!(
            "../../../../../bundles/ryeos-ui/.ryeos/views/ryeos/node/usage.yaml"
        ))
        .unwrap();
        assert_eq!(binding.widget, "sections");
        let response = json!({
            "totals": [
                {"label": "input tokens", "value": "400"},
                {"label": "spend (USD)", "value": "1.0000"}
            ],
            "chains": [{
                "chain_root_id": "T-b", "item_ref": "directive:ops/b",
                "summary": "300 in · 10 out · $0.7500 · 2 turns",
                "status": "completed", "spend_usd": 0.75
            }],
            "coverage": {"state": "partial", "reason": "settled_usage_projection"}
        });
        let section = |title: &str| {
            binding
                .sections
                .iter()
                .find(|s| s.title == title)
                .unwrap_or_else(|| panic!("section {title}"))
        };
        let totals = project_section(section("Totals"), &response);
        assert_eq!(totals.len(), 2);
        assert_eq!(totals[0].primary, "400");
        assert_eq!(totals[0].meta.as_deref(), Some("input tokens"));
        let chains = project_section(section("By execution"), &response);
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].primary, "directive:ops/b");
        assert_eq!(
            chains[0].meta.as_deref(),
            Some("300 in · 10 out · $0.7500 · 2 turns")
        );
        let coverage = project_section(section("Coverage"), &response);
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0].primary, "partial");
        assert_eq!(coverage[0].tone.as_deref(), Some("warn"));
    }

    #[test]
    fn actual_thread_detail_binding_projects_inspect_sections() {
        use crate::ui::content::{ViewBinding, project_section};
        let binding: ViewBinding = serde_yaml::from_str(include_str!(
            "../../../../../bundles/ryeos-ui/.ryeos/views/ryeos/threads/detail.yaml"
        ))
        .unwrap();
        assert_eq!(binding.widget, "sections");
        // One inspect response feeds every section; each reads a different
        // sub-value of it (thread / result / artifacts / coverage).
        let response = json!({
            "schema_version": "ryeos.thread.inspect.v1",
            "thread": { "thread_id": "T-ab", "item_ref": "directive:ops/base", "status": "running" },
            "result": { "outcome_code": "error", "error": "boom" },
            "artifacts": [ { "artifact_type": "file", "artifact_id": "artifact-one", "metadata": {} } ],
            "children": [ { "item_ref": "directive:ops/child", "status": "completed" } ],
            "outcome_coverage": {"state":"available","reason":"signed result available","thread_status":"running"}
        });
        let section = |title: &str| {
            binding
                .sections
                .iter()
                .find(|s| s.title == title)
                .unwrap_or_else(|| panic!("section {title}"))
        };

        // Summary: the whole `thread` sub-object → one row (item • status), toned.
        let summary = project_section(section("Summary"), &response);
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].primary, "directive:ops/base");
        assert_eq!(summary[0].meta.as_deref(), Some("running"));
        assert_eq!(summary[0].tone.as_deref(), Some("accent"));

        // Outcome: the `result` sub-object (outcome code + error), toned danger.
        let outcome = project_section(section("Outcome"), &response);
        assert_eq!(outcome.len(), 1);
        assert_eq!(outcome[0].primary, "error");
        assert_eq!(outcome[0].meta.as_deref(), Some("boom"));
        assert_eq!(outcome[0].tone.as_deref(), Some("danger"));

        // Isolation: the recorded fact shows as stored; unrecorded stays explicit.
        for (enforced, tone) in [(true, "good"), (false, "warn")] {
            let mut with_facts = response.clone();
            with_facts["launch_facts"] = json!([{
                "state": "recorded",
                "properties": {"isolation_enforced": enforced}
            }]);
            let isolation = project_section(section("Isolation enforced"), &with_facts);
            assert_eq!(isolation.len(), 1);
            assert_eq!(isolation[0].primary, "recorded");
            assert_eq!(isolation[0].meta.as_deref(), Some(&*enforced.to_string()));
            assert_eq!(isolation[0].tone.as_deref(), Some(tone));
        }
        let mut absent = response.clone();
        absent["launch_facts"] =
            json!([{"state": "absent", "reason": "no_admitted_launch_capsule"}]);
        let isolation = project_section(section("Isolation enforced"), &absent);
        assert_eq!(isolation[0].primary, "absent");
        assert_eq!(isolation[0].meta, None);
        assert_eq!(isolation[0].tone, None, "an unrecorded fact takes no tone");

        // Artifacts use their owner's ID/type, never a fabricated blob URI.
        let artifacts = project_section(section("Artifacts"), &response);
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].primary, "file");
        assert_eq!(artifacts[0].meta.as_deref(), Some("artifact-one"));
        assert!(
            binding
                .sections
                .iter()
                .all(|section| section.title != "Children"),
            "child hierarchy belongs to its separate execution View"
        );

        let coverage = project_section(section("Outcome coverage"), &response);
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0].primary, "available");
        assert_eq!(coverage[0].meta.as_deref(), Some("signed result available"));
        // Usage rows are the inspect response's own label/value pairs; absent
        // from a response they project to nothing rather than invented totals.
        assert!(project_section(section("Usage"), &response).is_empty());
        let with_usage = json!({"usage": [
            {"label": "input tokens", "value": "1200"},
            {"label": "spend (USD)", "value": "0.5000"}
        ]});
        let usage = project_section(section("Usage"), &with_usage);
        assert_eq!(usage.len(), 2);
        assert_eq!(usage[0].primary, "input tokens");
        assert_eq!(usage[0].meta.as_deref(), Some("1200"));
        assert_eq!(usage[1].primary, "spend (USD)");
        assert_eq!(usage[1].meta.as_deref(), Some("0.5000"));

        // Re-fetches on the selection facet; each section pulls the selected
        // thread via @facet, so an unset selection SUPPRESSES the fetch (D8)
        // rather than sending a null thread_id to the deny_unknown inspect svc.
        assert_eq!(
            binding.refresh.get("on_facet").and_then(|v| v.as_str()),
            Some("selection")
        );
        assert_eq!(
            binding
                .source(&section("Summary").source_channel)
                .expect("section source")
                .params["thread_id"],
            "@facet:selection.thread_id"
        );
    }

    #[test]
    fn actual_items_space_binding_projects_renamed_and_nested_fields() {
        use crate::ui::content::{ViewBinding, project_table, project_tone, table_columns};
        let binding: ViewBinding = serde_yaml::from_str(include_str!(
            "../../../../../bundles/ryeos-ui/.ryeos/views/ryeos/items/space.yaml"
        ))
        .unwrap();
        assert_eq!(binding.widget, "table");
        let columns = table_columns(&binding);
        assert_eq!(
            columns.iter().map(|c| c.field.as_str()).collect::<Vec<_>>(),
            ["canonical_ref", "kind", "space", "trust.class"]
        );
        let record = json!({
            "canonical_ref": "directive:ryeos/ops/base",
            "kind": "directive",
            "space": "bundle",
            "trust": { "class": "trusted" }
        });
        let rows = project_table(&binding, &json!({ "rows": [record.clone()] }), &columns, 0);
        assert_eq!(rows.len(), 1);
        // Trust is a nested object (`trust.class`, not a bare string); the
        // table binding resolves the nested path.
        assert_eq!(
            rows[0].cells,
            ["directive:ryeos/ops/base", "directive", "bundle", "trusted"]
        );
        // The nested tone path maps the same way.
        assert_eq!(rows[0].tone.as_deref(), Some("good"));
        assert_eq!(
            project_tone(&record, &binding.projections).as_deref(),
            Some("good")
        );
    }

    #[test]
    fn table_flat_cursor_selects_a_row_and_resolves_its_activation() {
        use crate::ui::event::{RyeosEvent, RyeosUiEvent};
        let session = session_with_surface(json!({
            "name": "t",
            "tiles": ["view:ryeos/threads/list"],
            "views": {
                "view:ryeos/threads/list": {
                    "widget": "table",
                    "sources": { "default": { "ref": "service:threads/list", "collection": "rows" } },
                    "projections": {
                        "columns": [
                            { "label": "thread", "field": "thread_id" },
                            { "label": "status", "field": "status" }
                        ],
                        "tone": { "field": "status", "map": { "running": "accent" }, "default": "neutral" }
                    },
                    "selection": { "activate": "inspect" },
                    "affordances": [{
                        "id": "inspect",
                        "label": "Inspect",
                        "invoke": { "plane": "ui", "facet": "selection", "value": { "thread": "{record.thread_id}" } }
                    }]
                }
            }
        }));
        let mut core = test_support_core(session);
        let key = tile_default_source_key(&core, core.active_view_set().unwrap().focused_tile);
        core.data.sources.insert(
            key.clone(),
            json!({ "schema": "ryeos.read.threads.list/v1", "coverage": { "state": "observed", "reason": "projection_locator_not_exhaustive" }, "rows": [
                { "thread_id": "T-ab", "status": "running" },
                { "thread_id": "T-cd", "status": "running" }
            ]}),
        );

        fn find_tile_view(node: &RyeosLayoutNodeVm) -> Option<&RyeosViewVm> {
            match node {
                RyeosLayoutNodeVm::Tile { view, .. } => Some(view.as_ref()),
                RyeosLayoutNodeVm::Split { first, second, .. } => {
                    find_tile_view(first).or_else(|| find_tile_view(second))
                }
            }
        }
        let selected_cells = |core: &RyeosCore| -> Vec<Vec<String>> {
            let vm = build_view_model(core);
            let root = vm
                .view_set
                .as_ref()
                .unwrap()
                .root
                .clone()
                .expect("layout root");
            match find_tile_view(&root).expect("tile view") {
                RyeosViewVm::Table { rows, .. } => rows
                    .iter()
                    .filter(|r| r.selected)
                    .map(|r| r.cells.clone())
                    .collect(),
                other => panic!("expected table view, got {other:?}"),
            }
        };

        // Flat cursor 1 = the second row; activation carries that row's record.
        core.dispatch(RyeosEvent::Ui {
            event: RyeosUiEvent::SetTileCursor {
                tile_id: core.active_view_set().unwrap().focused_tile.0.to_string(),
                index: 1,
            },
        });
        assert_eq!(
            selected_cells(&core),
            vec![vec!["T-cd".to_string(), "running".to_string()]]
        );
        match intent_for_focused_row(&core).expect("table row activates") {
            RyeosUiIntent::InvokeAffordance {
                affordance_id,
                record,
                ..
            } => {
                assert_eq!(affordance_id, "inspect");
                assert_eq!(record["thread_id"], "T-cd");
            }
            other => panic!("expected inspect invoke, got {other:?}"),
        }
    }

    #[test]
    fn command_overlay_surfaces_focused_row_cancel_but_not_the_activate() {
        let session = session_with_surface(json!({
            "name": "t",
            "tiles": ["view:ryeos/threads/list"],
            "views": {
                "view:ryeos/threads/list": {
                    "widget": "table",
                    "sources": { "default": { "ref": "service:threads/list", "collection": "rows" } },
                    "projections": { "columns": [ { "label": "thread", "field": "thread_id" } ] },
                    "selection": { "activate": "watch" },
                    "affordances": [
                        { "id": "watch", "label": "Watch",
                          "invoke": { "plane": "ui", "facet": "input.route",
                                      "merge": { "thread": "{record.thread_id}" },
                                      "open_view": "view:ryeos/chain/timeline" } },
                        { "id": "cancel", "label": "Cancel",
                          "invoke": { "plane": "rye", "ref": "service:commands/submit",
                                      "args": { "thread_id": "{record.thread_id}", "command_type": "cancel" } } }
                    ]
                }
            }
        }));
        let mut core = test_support_core(session);
        let key = tile_default_source_key(&core, core.active_view_set().unwrap().focused_tile);
        core.data.sources.insert(
            key,
            json!({ "schema": "ryeos.read.threads.list/v1", "coverage": { "state": "observed", "reason": "projection_locator_not_exhaustive" }, "rows": [ { "thread_id": "T-ab", "chain_root_id": "T-ab" } ] }),
        );

        let items = available_command_items(&core);
        // The focused row (default cursor 0 = T-ab) exposes a reachable Cancel
        // targeting that specific row.
        let cancel = items
            .iter()
            .find(|i| i.label == "Cancel")
            .expect("cancel overlay item");
        assert!(
            matches!(&cancel.intent,
                RyeosUiIntent::InvokeAffordance { view_ref, affordance_id, record, .. }
                    if view_ref == "view:ryeos/threads/list"
                        && affordance_id == "cancel"
                        && record["thread_id"] == "T-ab"),
            "cancel item must invoke the row's cancel affordance; got {:?}",
            cancel.intent
        );
        // The activate (watch) affordance is NOT duplicated as a context item —
        // it's already the row's Enter intent.
        assert!(
            !items.iter().any(|i| i.label == "Watch"),
            "activate affordance should not be surfaced as a context item"
        );
    }

    fn attention_view_session() -> crate::ui::model::BrowserSession {
        session_with_surface(json!({
            "name": "t",
            "tiles": ["view:ryeos/attention/panel"],
            "views": {
                "view:ryeos/attention/panel": {
                    "widget": "table",
                    "sources": { "default": { "ref": "service:ui/ryeos-ui/work/attention", "collection": "attention" } },
                    "projections": { "columns": [ { "label": "item", "field": "title" } ] },
                    "selection": { "activate": "open" },
                    "affordances": [
                        { "id": "open", "label": "Open", "category": "Open",
                          "invoke": { "plane": "ui", "facet": "selection", "value": {"thread_id": "{record.subject.thread_id}"} } },
                        { "id": "acknowledge", "label": "Acknowledge", "category": "Triage",
                          "enabled_when": { "field": "actions.acknowledge", "equals": true },
                          "disabled_reason": "Decide this one; it cannot be hidden.",
                          "invoke": { "plane": "rye", "ref": "service:ui/ryeos-ui/work/acknowledge",
                                      "args": { "item_id": "{record.id}" } } },
                        { "id": "plain", "label": "Plain",
                          "invoke": { "plane": "ui", "facet": "selection", "value": {"x": 1} } }
                    ]
                }
            }
        }))
    }

    #[test]
    fn command_overlay_groups_a_rows_actions_and_explains_a_disabled_one() {
        let mut core = test_support_core(attention_view_session());
        let key = tile_default_source_key(&core, core.active_view_set().unwrap().focused_tile);
        core.data.sources.insert(
            key,
            json!({ "attention": [
                {"id": "failed_run:T-1", "title": "Run failed", "subject": {"thread_id": "T-1"},
                 "actions": {"open": true, "acknowledge": true}},
                {"id": "approval:A-1", "title": "Approval requested", "subject": {"thread_id": "T-2"},
                 "actions": {"open": true, "acknowledge": false}},
            ] }),
        );
        let hint_of = |core: &RyeosCore, label: &str| {
            let items = available_command_items(core);
            let item = items
                .iter()
                .find(|item| item.label == label)
                .unwrap_or_else(|| panic!("{label} is offered"));
            (item.hint.clone(), item.enabled)
        };
        // An eligible row: the action is enabled and led by its group.
        assert_eq!(
            hint_of(&core, "Acknowledge"),
            ("Triage · focused row".to_string(), true)
        );
        // An action with no group keeps the plain hint.
        assert_eq!(hint_of(&core, "Plain"), ("focused row".to_string(), true));

        core.dispatch(RyeosEvent::Ui {
            event: RyeosUiEvent::SetTileCursor {
                tile_id: core.active_view_set().unwrap().focused_tile.0.to_string(),
                index: 1,
            },
        });
        // A row whose kind cannot be hidden: still listed, disabled, with why.
        assert_eq!(
            hint_of(&core, "Acknowledge"),
            (
                "Triage · Decide this one; it cannot be hidden.".to_string(),
                false
            )
        );
    }

    #[test]
    fn the_bars_show_the_daemons_attention_counts_and_nothing_else() {
        let mut core = test_support_core(attention_view_session());
        let segments = |core: &RyeosCore| {
            build_view_model(core)
                .presentation
                .chrome
                .status_bar
                .segments
        };
        assert!(segments(&core).is_empty(), "no queue reported, no counts");

        core.data.attention = Some(
            serde_json::from_value(json!({
                "attention": [],
                "counts": {"total": 3, "by_kind": [
                    {"kind": "approval", "label": "approvals", "tone": "warn", "count": 2},
                    {"kind": "candidate", "label": "candidates", "tone": "warn", "count": 0},
                    {"kind": "failed_run", "label": "failed", "tone": "danger", "count": 1},
                ]},
            }))
            .unwrap(),
        );
        let shown = segments(&core)
            .into_iter()
            .map(|segment| (segment.id, segment.label, segment.value, segment.tone))
            .collect::<Vec<_>>();
        assert_eq!(
            shown,
            vec![
                (
                    "attention:approval".to_string(),
                    Some("approvals".to_string()),
                    "2".to_string(),
                    RyeosTone::Warn
                ),
                (
                    "attention:failed_run".to_string(),
                    Some("failed".to_string()),
                    "1".to_string(),
                    RyeosTone::Danger
                ),
            ]
        );
    }

    #[test]
    fn captured_dialog_row_uses_its_own_view_binding_not_the_active_tile() {
        let mut session = session();
        let root_attachment_id = session.root_attachment_id.clone();
        let shared = session
            .binding_attachments
            .iter_mut()
            .find(|entry| entry.binding_attachment_id == root_attachment_id)
            .unwrap();
        shared.presentation.views.insert(
            "view:ryeos/launcher".into(),
            json!({
                "widget":"table",
                "sources":{"default":{"ref":"service:threads/list","collection":"rows"}},
                "projections":{"columns":[{"label":"thread","field":"thread_id"}]},
                "selection":{"activate":"watch"},
                "affordances":[
                    {"id":"watch","label":"Watch","invoke":{"plane":"ui","facet":"selection","value":{"thread":"{record.thread_id}"}}},
                    {"id":"cancel","label":"Cancel","invoke":{"plane":"rye","ref":"service:commands/submit","args":{"thread_id":"{record.thread_id}","command_type":"cancel"}}}
                ]
            }),
        );
        let mut core = test_support_core(session);
        core.presentation
            .as_mut()
            .unwrap()
            .open_dialog("launcher", None)
            .unwrap();
        let shared = core.presentation.as_ref().unwrap().dialogs()["launcher"]
            .view()
            .instance_key()
            .clone();
        assert_ne!(core.mounted_view_ref(&shared), Some("view:test/home"));
        let source_key =
            super::super::source_key::RyeosSourceInstanceKey::named(shared.clone(), "default")
                .encode();
        core.data.sources.insert(
            source_key,
            json!({"schema":"ryeos.read.threads.list/v1","coverage":{"state":"observed","reason":"projection_locator_not_exhaustive"},"rows":[{"thread_id":"T-dialog"}]}),
        );
        let items = available_command_items_with_focus(&core, Some(&shared));
        assert!(items.iter().any(|item| matches!(&item.intent,
            RyeosUiIntent::InvokeAffordance { instance_key, view_ref, affordance_id, record }
                if instance_key == &shared
                    && view_ref == "view:ryeos/launcher"
                    && affordance_id == "cancel"
                    && record["thread_id"] == "T-dialog"
        )));
    }

    #[test]
    fn shipped_history_exposes_both_comparison_actions_through_shared_overlay() {
        let history: serde_json::Value = serde_yaml::from_str(include_str!(
            "../../../../../bundles/ryeos-ui/.ryeos/views/ryeos/threads/history.yaml"
        ))
        .unwrap();
        let session = session_with_surface(json!({
            "name": "t",
            "tiles": ["view:ryeos/threads/history"],
            "views": { "view:ryeos/threads/history": history }
        }));
        let mut core = test_support_core(session);
        let key = tile_default_source_key(&core, core.active_view_set().unwrap().focused_tile);
        core.data.sources.insert(
            key,
            json!({ "schema": "ryeos.read.threads.list/v1", "coverage": { "state": "observed", "reason": "projection_locator_not_exhaustive" }, "rows": [{
                "thread_id": "T-ab",
                "chain_root_id": "T-ab",
                "kind": "graph",
                "item_ref": "graph:test/run",
                "status": "completed",
                "created_at": "2026-08-10T00:00:00Z"
            }] }),
        );

        let items = available_command_items(&core);
        for (label, affordance_id) in [
            ("Compare as left", "compare-left"),
            ("Compare as right", "compare-right"),
        ] {
            let item = items
                .iter()
                .find(|item| item.label == label)
                .unwrap_or_else(|| panic!("missing shared action {label}"));
            assert!(matches!(&item.intent,
                RyeosUiIntent::InvokeAffordance { view_ref, affordance_id: actual, record, .. }
                    if view_ref == "view:ryeos/threads/history"
                        && actual == affordance_id
                        && record["thread_id"] == "T-ab"));
        }
    }

    /// A single focused timeline tile over a timeline-service response, with
    /// the point on the newest entry.
    fn feed_core(items: serde_json::Value) -> RyeosCore {
        feed_core_with(items, json!({}))
    }

    fn feed_core_with(items: serde_json::Value, projections: serde_json::Value) -> RyeosCore {
        let session = session_with_surface(json!({
            "name": "t",
            "tiles": ["view:ryeos/chain/timeline"],
            "views": {
                "view:ryeos/chain/timeline": {
                    "widget": "timeline",
                    "sources": { "default": {
                        "ref": "service:ui/ryeos-ui/timeline/thread", "collection": "items"
                    } },
                    "projections": projections
                }
            }
        }));
        let mut core = test_support_core(session);
        let tile_key = core.active_view_set().unwrap().focused_tile.0.to_string();
        let key = tile_default_source_key(&core, core.active_view_set().unwrap().focused_tile);
        core.data.sources.insert(
            key.clone(),
            json!({ "chain_root_id": "R-1", "items": items, "older": 0 }),
        );
        core.dispatch(RyeosEvent::Ui {
            event: RyeosUiEvent::SetTileCursor {
                tile_id: tile_key,
                index: 0,
            },
        });
        core
    }

    fn outcome(state: &str, reason: Option<&str>) -> serde_json::Value {
        let slots = match reason {
            Some(reason) => json!({ "reason": reason }),
            None => json!({}),
        };
        json!({
            "item": "entry", "id": "out-1", "type": "outcome", "state": state,
            "tone": null, "thread": "T-1", "parent": null, "exchange": null,
            "counts_as": null, "slots": slots, "seq": [2, 2], "ts": ["t", "t"]
        })
    }

    fn activity(id: &str, seq: [i64; 2]) -> serde_json::Value {
        json!({
            "item": "entry", "id": id, "type": "activity", "state": "done",
            "tone": null, "thread": "T-1", "parent": null, "exchange": "x1",
            "counts_as": null, "slots": {"headline": id}, "seq": seq, "ts": ["t", "t"]
        })
    }

    fn timeline_entries(core: &RyeosCore) -> Vec<String> {
        let instance = core.focused_view_instance_key().unwrap();
        match view_vm_for_instance(core, &instance).unwrap() {
            RyeosViewVm::Timeline { entries, .. } => {
                entries.iter().map(|entry| entry.label()).collect()
            }
            other => panic!("expected a timeline, got {other:?}"),
        }
    }

    fn press(core: &mut RyeosCore, ch: char, shift: bool) -> Vec<crate::ui::RyeosEffect> {
        let event = crate::ui::RyeosKeyEvent {
            key: crate::ui::RyeosKey::Char(ch),
            modifiers: crate::ui::RyeosKeyModifiers {
                shift,
                ..Default::default()
            },
        };
        let command = crate::ui::ryeos_key_command(event, core.key_context());
        core.apply_key_command(command)
    }

    #[test]
    fn messages_and_prose_are_never_expandable() {
        let entry = |id: &str, kind: &str, state: &str| {
            json!({
                "item": "entry", "id": id, "type": kind, "state": state,
                "tone": null, "thread": "T-1", "parent": null, "exchange": null,
                "counts_as": null, "slots": {"headline": id, "body": id},
                "seq": [1, 1], "ts": ["t", "t"]
            })
        };
        let core = feed_core_with(
            json!([
                entry("said", "message", "done"),
                entry("wrote", "prose", "done"),
                activity("read", [3, 3]),
            ]),
            json!({"expand": {"fields": ["state"]}}),
        );
        let instance = core.focused_view_instance_key().unwrap();
        let RyeosViewVm::Timeline {
            entry_roles,
            entry_expandable,
            ..
        } = view_vm_for_instance(&core, &instance).unwrap()
        else {
            panic!("expected a timeline");
        };
        let expandable = |role: &str| {
            entry_roles
                .iter()
                .zip(&entry_expandable)
                .filter(|(entry_role, _)| entry_role.as_str() == role)
                .map(|(_, expandable)| *expandable)
                .collect::<Vec<_>>()
        };
        assert_eq!(expandable("message"), [false]);
        assert_eq!(expandable("prose"), [false]);
        assert_eq!(expandable("activity"), [true]);
    }

    #[test]
    fn y_copies_the_entry_under_the_point_as_plain_text() {
        let mut core = feed_core(json!([activity("one", [1, 1]), activity("two", [2, 2])]));
        let effects = press(&mut core, 'y', false);
        assert!(
            matches!(
                effects.as_slice(),
                [RyeosEffect { kind: RyeosEffectKind::CopyToClipboard { text }, .. }]
                    if text == "two, done"
            ),
            "got {effects:?}"
        );
    }

    #[test]
    fn f_opens_the_collapsed_cluster_under_the_point_and_again_folds_it() {
        let cluster = json!({
            "item": "cluster", "id": "c1", "headline": "2 operations",
            "members": [activity("one", [1, 1]), activity("two", [2, 2])]
        });
        let mut core = feed_core(json!([cluster]));
        // A cluster starts folded: only its header shows, and the point is on it.
        assert!(core.key_context().focused_timeline_foldable);
        assert_eq!(timeline_entries(&core).len(), 1, "members are hidden");
        press(&mut core, 'f', false);
        assert_eq!(timeline_entries(&core).len(), 3, "members are shown");
        press(&mut core, 'f', false);
        assert_eq!(timeline_entries(&core).len(), 1, "members are hidden again");
    }

    #[test]
    fn raw_response_is_copied_or_inspected_by_the_action_that_asked() {
        let mut core = feed_core(json!([activity("one", [1, 1])]));
        let key = tile_default_source_key(&core, core.active_view_set().unwrap().focused_tile);
        let response = json!({
            "from_chain_seq": 1, "to_chain_seq": 1, "truncated": false,
            "events": [{"chain_seq": 1, "event_type": "x"}]
        });
        core.data.pending_timeline_raw = Some(crate::ui::timeline::PendingTimelineRaw {
            source_key: key.clone(),
            action: crate::ui::timeline::RyeosTimelineEntryAction::CopyRaw,
        });
        let effects = core.settle_timeline_raw(&key, &response);
        assert!(matches!(
            effects.as_slice(),
            [RyeosEffect { kind: RyeosEffectKind::CopyToClipboard { text }, .. }]
                if text.contains("\"chain_seq\": 1")
        ));
        assert!(core.data.pending_timeline_raw.is_none());
        // A response nobody asked for does nothing.
        assert!(core.settle_timeline_raw(&key, &response).is_empty());

        core.data.pending_timeline_raw = Some(crate::ui::timeline::PendingTimelineRaw {
            source_key: key.clone(),
            action: crate::ui::timeline::RyeosTimelineEntryAction::InspectRaw,
        });
        core.settle_timeline_raw(&key, &response);
        assert_eq!(
            active_selection(&core)["summary"]["title"],
            "Raw events 1–1"
        );
    }

    #[test]
    fn a_timeline_with_no_response_still_shows_its_loading_state() {
        let core = feed_core(json!([]));
        let instance = core.focused_view_instance_key().unwrap();
        // Empty response: the empty state.
        let RyeosViewVm::Timeline { source_status, .. } =
            view_vm_for_instance(&core, &instance).unwrap()
        else {
            panic!("expected a timeline");
        };
        assert_eq!(source_status.unwrap().state, "empty");
        // No response at all: loading, with the retry key unavailable.
        let mut core = core;
        let key = tile_default_source_key(&core, core.active_view_set().unwrap().focused_tile);
        core.data.sources.remove(&key);
        let RyeosViewVm::Timeline { source_status, .. } =
            view_vm_for_instance(&core, &instance).unwrap()
        else {
            panic!("expected a timeline");
        };
        assert_eq!(source_status.unwrap().state, "loading");
        assert!(!core.key_context().focused_source_failed);
        // A failed fetch can be retried with `r`.
        core.data.source_errors.insert(
            key,
            crate::ui::effect::RyeosUiError::definite("boom", "it broke"),
        );
        assert!(core.key_context().focused_source_failed);
        press(&mut core, 'r', false);
    }

    #[test]
    fn command_overlay_offers_inspect_on_an_outcome_that_carries_a_reason() {
        let core = feed_core(json!([outcome("failed", Some("boom"))]));
        let items = available_command_items(&core);
        let inspect = items
            .iter()
            .find(|i| i.label == "Inspect selection")
            .expect("inspect item on an outcome with a reason");
        assert!(
            matches!(&inspect.intent, RyeosUiIntent::InspectSummary { title, .. } if title == "failed — boom")
        );
    }

    #[test]
    fn command_overlay_offers_retry_on_an_outcome_that_projects_a_retry_input() {
        let mut failed = outcome("failed", Some("boom"));
        failed["slots"]["retry_input"] = json!("do it");
        let core = feed_core(json!([failed]));
        let items = available_command_items(&core);
        let inspect = items
            .iter()
            .find(|i| i.label == "Inspect selection")
            .expect("inspect item");
        assert!(
            matches!(&inspect.secondary_intent,
                Some(RyeosUiIntent::PrefillRetryTurn { thread_id, chain_root_id, input })
                    if thread_id == "T-1" && chain_root_id == "R-1" && input == "do it"),
            "retry is the inspect item's secondary; got {:?}",
            inspect.secondary_intent
        );
        let retry = items
            .iter()
            .find(|i| i.label == "Retry failed turn")
            .expect("distinct retry item");
        assert!(matches!(
            &retry.intent,
            RyeosUiIntent::PrefillRetryTurn { thread_id, .. } if thread_id == "T-1"
        ));
        // Without the projected input there is no retry.
        let core = feed_core(json!([outcome("failed", Some("boom"))]));
        assert!(
            !available_command_items(&core)
                .iter()
                .any(|i| i.label == "Retry failed turn")
        );
    }

    #[test]
    fn command_overlay_offers_nothing_on_an_outcome_without_a_reason() {
        let core = feed_core(json!([outcome("completed", None)]));
        let items = available_command_items(&core);
        assert!(!items.iter().any(|i| i.label == "Inspect selection"));
    }

    fn input_session(view: serde_json::Value) -> crate::ui::model::RyeosCore {
        let session = session_with_surface(json!({
            "name": "t",
            "tiles": ["view:ryeos/input"],
            "views": { "view:ryeos/input": view }
        }));
        let mut core = test_support_core(session);
        core.focused_input = Some(input_tile_key(&core));
        core
    }

    #[test]
    fn input_view_renders_its_prompt() {
        let core = input_session(json!({
            "widget": "text",
            "input": { "id": "line", "placeholder": "Ask or run a command", "submit": "route" }
        }));
        let vm = build_view_model(&core);
        let input = tile_input(&vm);
        assert_eq!(input.placeholder, "Ask or run a command");
    }

    #[test]
    fn view_set_vm_serializes_stable_view_instance_keys() {
        let mut core = test_support_core(session_with_surface(json!({"name":"Empty"})));
        let presentation_id = core.presentation.as_ref().unwrap().id().clone();
        let surface_id = core.active_surface().unwrap().id().clone();
        let tile_id = core
            .active_view_set_mut()
            .unwrap()
            .add_tile(
                crate::view_set::ViewSpec::bound("view:test/missing"),
                &presentation_id,
                &surface_id,
            )
            .expect("fixture layout accepts view");
        let vm = build_view_model(&core);
        let root = vm
            .view_set
            .as_ref()
            .unwrap()
            .root
            .clone()
            .expect("mounted center tile");
        let RyeosLayoutNodeVm::Tile { instance_key, .. } = root else {
            panic!("one tile renders as a leaf");
        };
        assert_eq!(
            instance_key,
            core.active_view_set().unwrap().tiles[&tile_id].instance_key
        );
        assert_eq!(
            serde_json::to_value(instance_key).unwrap(),
            json!(
                core.active_view_set().unwrap().tiles[&tile_id]
                    .instance_key
                    .as_str()
            )
        );
    }

    #[test]
    fn target_label_override_wins_over_derived_strip() {
        let core = input_session(json!({
            "widget": "text",
            "input": { "id": "line", "target_label": "thread input", "submit": "route" }
        }));
        let vm = build_view_model(&core);
        let input = tile_input(&vm);
        assert_eq!(input.route_label, "→ thread input");
    }

    #[test]
    fn completion_uses_the_inputs_completion_source() {
        let mut core = input_session(json!({
            "widget": "text",
            "input": {
                "id": "line",
                "submit": "route",
                "completion": { "ref": "service:commands/list", "collection": "commands" }
            }
        }));
        core.data.sources.insert(
            crate::ui::source_key::RyeosSourceInstanceKey::completion(
                input_tile_key(&core),
                "line",
            )
            .encode(),
            json!({
                "commands": [
                    { "invocable": true, "tokens": ["thread", "list"], "description": "List threads" },
                    { "invocable": true, "tokens": ["thread", "get"], "description": "Get thread" }
                ]
            }),
        );
        *core
            .focused_input_buffer_mut()
            .expect("input buffer exists") = crate::ui::model::RyeosInputState {
            text: "/thread ".to_string(),
            cursor: "/thread ".len(),
            ..Default::default()
        };
        let vm = build_view_model(&core);
        let input = tile_input(&vm);
        assert!(
            input
                .completion
                .iter()
                .any(|s| s.contains("get") && s.contains("list")),
            "completion lists next slash tokens: {:?}",
            input.completion
        );
    }

    #[test]
    fn input_without_completion_source_has_no_suggestions() {
        let mut core = input_session(json!({
            "widget": "text",
            "input": { "id": "line", "submit": "route" }
        }));
        core.data.sources.insert(
            crate::ui::source_key::RyeosSourceInstanceKey::completion(
                input_tile_key(&core),
                "line",
            )
            .encode(),
            json!({ "commands": [
                { "invocable": true, "tokens": ["thread", "list"] }
            ] }),
        );
        *core
            .focused_input_buffer_mut()
            .expect("input buffer exists") = crate::ui::model::RyeosInputState {
            text: "/thr".to_string(),
            cursor: 4,
            ..Default::default()
        };
        let vm = build_view_model(&core);
        let input = tile_input(&vm);
        assert!(
            input.completion.is_empty(),
            "no completion source -> no suggestions"
        );
    }

    #[test]
    fn completion_shows_mention_refs_inside_an_at_token() {
        let mut core = input_session(json!({
            "widget": "text",
            "input": {
                "id": "line",
                "submit": "route",
                "mentions": {
                    "ref": "service:threads/list",
                    "collection": "rows",
                    "reference": "thread_id",
                    "label": "item_ref"
                }
            }
        }));
        core.data.sources.insert(
            crate::ui::source_key::RyeosSourceInstanceKey::mention(input_tile_key(&core), "line")
                .encode(),
            json!({ "schema": "ryeos.read.threads.list/v1", "coverage": { "state": "observed", "reason": "projection_locator_not_exhaustive" }, "rows": [
                { "thread_id": "T-ab", "item_ref": "directive:ops/base" },
                { "thread_id": "T-cd", "item_ref": "directive:demo/chat" }
            ]}),
        );
        *core
            .focused_input_buffer_mut()
            .expect("input buffer exists") = crate::ui::model::RyeosInputState {
            text: "ping @directive".to_string(),
            cursor: "ping @directive".len(),
            ..Default::default()
        };
        let vm = build_view_model(&core);
        let input = tile_input(&vm);
        assert!(
            input
                .completion
                .iter()
                .any(|s| s.contains("directive:ops/base") && s.contains("directive:demo/chat")),
            "mention hint lists matching refs by label: {:?}",
            input.completion
        );
    }

    #[test]
    fn launcher_projects_typed_source_and_destination_transfer_choices() {
        let mut session = crate::ui::reducer::test_support::session();
        let mut destination = session.presentations[0].clone();
        destination.presentation_id = "22222222-2222-4222-8222-222222222222".into();
        destination.thread_id = Some("destination-seat".into());
        destination.chain_root_id = Some("destination-root".into());
        session.presentations.push(destination);
        let mut core = test_support_core(session);
        claim_fixture_producer(&mut core);
        let choices = available_command_items(&core);
        assert!(choices.iter().any(|choice| matches!(
            &choice.intent,
            RyeosUiIntent::BeginTransfer {
                mode: crate::ui::transfer_export::UiTransferExportMode::Move,
                source: crate::ui::event::UiTransferSourceSelection::SurfaceViewSets { .. },
                destination_presentation_id,
            } if destination_presentation_id == "22222222-2222-4222-8222-222222222222"
        )));
        assert!(!choices.iter().any(|choice| matches!(
            &choice.intent,
            RyeosUiIntent::BeginTransfer { destination_presentation_id, .. }
                if destination_presentation_id == FIXTURE_PRESENTATION_ID
        )));
        assert!(choices.iter().any(|choice| {
            matches!(
                &choice.intent,
                RyeosUiIntent::BeginTransfer {
                    mode: crate::ui::transfer_export::UiTransferExportMode::Move,
                    ..
                }
            ) && choice
                .label
                .contains("22222222-2222-4222-8222-222222222222")
                && choice.hint.contains("acknowledged freeze")
        }));
        assert!(choices.iter().any(|choice| matches!(
            &choice.intent,
            RyeosUiIntent::BeginTransfer {
                mode: crate::ui::transfer_export::UiTransferExportMode::Copy,
                ..
            }
        ) && choice.hint.contains("fresh required inputs")));
    }

    #[test]
    fn launcher_new_document_uses_exact_root_without_replacing_current_producer() {
        let session = crate::ui::reducer::test_support::session();
        let mut core = test_support_core(session);
        core.supports_independent_documents = true;
        claim_fixture_producer(&mut core);
        let producer = core.presentation_operations.producer.clone();
        let choice = available_command_items(&core)
            .into_iter()
            .find(|choice| matches!(&choice.intent, RyeosUiIntent::OpenNewPresentationDocument))
            .expect("new document action is reachable");
        assert!(choice.enabled);
        let effects = core.dispatch_intent(choice.intent);
        assert!(matches!(effects.as_slice(), [effect] if matches!(
            &effect.kind,
            crate::ui::effect::RyeosEffectKind::OpenNewPresentationDocument {
                expected_session_id,
                root_binding,
            } if expected_session_id == &core.data.session.as_ref().unwrap().session_id
                && root_binding == core.presentation.as_ref().unwrap().root_binding()
        )));
        assert_eq!(core.presentation_operations.producer, producer);
    }

    #[test]
    fn new_document_action_survives_zero_surfaces() {
        let mut core = test_support_core(shared_session());
        core.supports_independent_documents = true;
        claim_fixture_producer(&mut core);
        assert!(core.active_surface().is_none());
        assert!(available_command_items(&core).iter().any(|choice| {
            choice.enabled && matches!(&choice.intent, RyeosUiIntent::OpenNewPresentationDocument)
        }));
    }

    #[test]
    fn unsupported_document_host_disables_projection_and_direct_intent() {
        let mut core = test_support_core(crate::ui::reducer::test_support::session());
        claim_fixture_producer(&mut core);
        assert!(!core.supports_independent_documents);
        let choice = available_command_items(&core)
            .into_iter()
            .find(|choice| matches!(choice.intent, RyeosUiIntent::OpenNewPresentationDocument))
            .unwrap();
        assert!(!choice.enabled);
        assert!(choice.hint.contains("does not support"));
        let producer = core.presentation_operations.producer.clone();
        assert!(
            core.dispatch_intent(RyeosUiIntent::OpenNewPresentationDocument)
                .is_empty()
        );
        assert_eq!(core.presentation_operations.producer, producer);
        assert!(!core.ui.notices.is_empty());
        assert!(
            available_command_items(&core)
                .iter()
                .any(|choice| choice.label == "New view set" && choice.enabled)
        );
    }

    #[test]
    fn start_replacement_preserves_document_host_implementation_fact() {
        for supported in [false, true] {
            let mut core = test_support_core(shared_session());
            claim_fixture_producer(&mut core);
            core.supports_independent_documents = supported;
            let session = core.data.session.clone().unwrap();
            let presentation_id = core
                .presentation_operations
                .producer
                .as_ref()
                .unwrap()
                .presentation_id
                .clone();
            let viewport = core.runtime.viewport;
            let now_ms = core.runtime.now_ms;
            core.dispatch(crate::ui::event::RyeosEvent::Start {
                session,
                presentation_id,
                viewport,
                now_ms,
            });
            assert_eq!(core.supports_independent_documents, supported);
            assert!(
                core.presentation_operations.producer.is_none(),
                "Start must actually replace the producer-bearing Core"
            );
        }
    }

    #[test]
    fn replace_session_result_preserves_document_host_implementation_fact() {
        for supported in [false, true] {
            let mut core = test_support_core(shared_session());
            core.supports_independent_documents = supported;
            let session = core.data.session.clone().unwrap();
            let presentation_id = core.presentation.as_ref().unwrap().id().as_str().to_owned();
            let membership = session
                .presentations
                .iter()
                .find(|membership| membership.presentation_id == presentation_id)
                .unwrap();
            let thread_id = membership.thread_id.clone().unwrap();
            let chain_root_id = membership.chain_root_id.clone().unwrap();
            // The successor replays exactly the initialization the predecessor
            // already holds at chain position zero.
            let initialization = core.seat.events()[0].clone();
            let replayed = crate::ui::seat::RetainedSeatEvent {
                evidence: ryeos_ui_presentation_contract::transfer::TransferEvidence {
                    event_hash: "ab".repeat(32),
                    chain_seq: initialization.seq,
                },
                event: initialization,
                thread_id,
                chain_root_id,
            };
            let effect_id = 41;
            core.pending_effects.insert(
                effect_id,
                crate::ui::effect::RyeosEffectKind::ReplaceSession {
                    session_id: session.session_id.clone(),
                    launch_url: "/ui".into(),
                },
            );
            assert!(core.seat.evidence_at_sequence(0).is_none());
            let next_effect_id = core.next_effect_id;
            core.dispatch(crate::ui::event::RyeosEvent::EffectResult {
                result: crate::ui::effect::RyeosEffectResult {
                    id: effect_id,
                    ok: true,
                    kind: crate::ui::effect::RyeosEffectResultKind::BrowserOnly,
                    data: Some(json!({
                        "session": session,
                        "presentation_id": presentation_id,
                        "replayed": [replayed],
                    })),
                    error: None,
                },
            });
            assert!(!core.pending_effects.contains_key(&effect_id));
            assert!(
                core.seat.evidence_at_sequence(0).is_some(),
                "the successor Core must actually have been adopted"
            );
            assert!(core.next_effect_id >= next_effect_id);
            assert_eq!(core.supports_independent_documents, supported);
        }
    }
}
