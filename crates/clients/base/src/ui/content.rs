//! Views as content: bindings of widget primitives to data sources with
//! declared projections.
//!
//! The engine knows *rows widget*, *key_value widget*, *timeline widget* —
//! never a product noun. Everything semantic here is data shipped in
//! signed `view:` items: which service feeds a tile, how source JSON
//! projects into widget fields, what affordances rows expose. Projections
//! are flat field paths plus one declared tone map — anything needing
//! logic belongs in the source service, not here.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// A resolved `view:` item, embedded in the effective surface at session
/// time. Every view remains an addressable, overridable item; this is its
/// composed value as the engine consumes it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewBinding {
    /// Closed Rust-owned presentation metadata, not a second executable source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_projection: Option<super::local_projection::ViewLocalProjection>,
    /// Canonical parent ref retained by the engine's effective composer as
    /// provenance. The client consumes the already-composed fields and never
    /// resolves this ref itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extends: Option<String>,
    /// One of the closed widget primitives: rows | text | document |
    /// key_value | timeline. Unknown widgets degrade visibly.
    #[serde(default)]
    pub widget: String,
    /// The view item's authored `name:` (content, like `description`). Used
    /// for the tile header and view-overlay label so chrome shows the authored
    /// title rather than the munged ref tail. Absent for views that don't
    /// declare one — callers fall back to the ref tail.
    #[serde(default)]
    pub name: Option<String>,
    /// The view's authored display `title:` — the launcher/header label a
    /// human reads, where `name` stays the item's slug. Absent → callers
    /// fall back to `name`, then the ref tail.
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    /// Named, independently refreshed data channels. Sourceless views keep
    /// this map empty; ordinary one-source widgets conventionally use
    /// `sources.default` without granting that channel special semantics.
    #[serde(default)]
    pub sources: BTreeMap<String, SourceBinding>,
    /// Static content for sourceless views (e.g. the home brand panel).
    /// Open JSON — projected by renderers, never typed per-view.
    #[serde(default)]
    pub body: Value,
    /// Optional renderer-neutral presentation hints. These are view-level
    /// content declarations, not widget data: chrome/background/position.
    #[serde(default)]
    pub presentation: ViewPresentation,
    /// A seat-fold facet path this view renders directly as its data, in
    /// place of a service fetch — e.g. an inspector showing `selection.summary`
    /// (an inline event detail written by an inspect intent) without a round
    /// trip. Reuses the `@facet:` grammar: when the facet resolves to a value
    /// it becomes the view's response; when it is absent the view falls back
    /// to its named source fetch. Mechanism, not a view ref — the engine names no
    /// view, only a fold path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facet: Option<String>,
    #[serde(default)]
    pub projections: Value,
    /// The signed picture this view draws behind its content. Only a
    /// node-authored view may name one; the daemon drops it from a
    /// project-authored view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<crate::art::ArtRef>,
    /// Row-activation binding for the `rows` and `table` widgets:
    /// `selection.activate: <affordance_id>`. Explicit — there is no
    /// implicit "first affordance" activation. A `timeline` view names the
    /// affordance its "N older" line fires, handed `{older, next_limit}`.
    #[serde(default)]
    pub selection: Option<SelectionBinding>,
    /// The one new optional capability: a singular transient input buffer
    /// (one per view; there is no `inputs:` list).
    #[serde(default)]
    pub input: Option<InputBlock>,
    #[serde(default)]
    pub affordances: Vec<Value>,
    /// Sections for the `sections` widget: each a titled group with its own
    /// source + projection, fetched and projected independently. Empty for
    /// every non-sections widget.
    #[serde(default)]
    pub sections: Vec<SectionBinding>,
    /// The `hero` widget's authored block; absent for every other widget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hero: Option<super::hero::HeroSpec>,
    #[serde(default)]
    pub refresh: Value,
    /// Shared renderer-neutral field controls. The complete mapping composes
    /// atomically so a child cannot inherit half of a cursor authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_state: Option<FieldStateBinding>,
    /// The view item's canonical ref (provenance chrome).
    #[serde(default)]
    pub view_ref: Option<String>,
    /// Set when this binding could not be parsed/validated from the
    /// embedded surface. The renderer shows the reason instead of the
    /// view — degrade honestly, never drop silently.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded: Option<String>,
    /// Daemon-stamped marker: present only when this view was authored from
    /// project space. Absent for bundle (node) views.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorship: Option<ItemAuthorship>,
}

/// Where a composed item was authored, as stamped by the daemon. Only
/// project-authored items carry it; the daemon owns the value. Every part
/// beyond `space` and `trust_class` may be absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemAuthorship {
    pub space: String,
    pub trust_class: String,
    /// The item's canonical ref.
    #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
    pub item_ref: Option<String>,
    /// Absent when the item is unsigned or the signer is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<ItemSigner>,
    /// The sources the daemon actually bound for this item.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_refs: Vec<String>,
}

/// The key that signed a project-authored item, with the node's label for it
/// when the node has one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemSigner {
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl ItemAuthorship {
    /// The signer's display name: the node's label, else the first eight
    /// characters of the fingerprint. `None` when there is no signer.
    pub fn signer_label(&self) -> Option<String> {
        let signer = self.signer.as_ref()?;
        Some(
            match signer.name.as_deref().filter(|name| !name.is_empty()) {
                Some(name) => name.to_owned(),
                None => signer.fingerprint.chars().take(8).collect(),
            },
        )
    }

    /// The word shown where a signer would be, when there is none.
    pub fn trust_word(&self) -> &str {
        match self.trust_class.as_str() {
            "trusted_project" => "trusted",
            "untrusted_project" => "untrusted",
            other => other,
        }
    }

    /// Signer label, or the trust word when the item has no signer. An item
    /// that is not trusted (untrusted, unendorsed or unsigned) always leads
    /// with its trust word, so a signer's name never reads as admission.
    pub fn mark_tail(&self) -> String {
        match self.signer_label() {
            Some(signer) if self.trust_class == "trusted_project" => signer,
            Some(signer) => format!("{} \u{b7} {signer}", self.trust_word()),
            None => self.trust_word().to_owned(),
        }
    }
}

/// Renderer-neutral presentation eligibility for one signed affordance.
/// This can hide or disable a control; it never grants execution authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffordanceEligibility {
    pub visible: bool,
    pub enabled: bool,
    pub disabled_reason: Option<String>,
}

/// Validate the deliberately small condition language used by affordances.
/// Conditions may compare a record field with a JSON scalar, or conjoin a
/// bounded list of those comparisons. Product semantics stay in signed data.
pub fn validate_affordance_eligibility(affordance: &Value) -> Result<(), String> {
    for key in ["visible_when", "enabled_when"] {
        if let Some(condition) = affordance.get(key) {
            validate_affordance_condition(condition, 0)?;
        }
    }
    if let Some(reason) = affordance.get("disabled_reason") {
        let reason = reason
            .as_str()
            .ok_or_else(|| "affordance disabled_reason must be a string".to_string())?;
        if reason.is_empty()
            || reason.len() > 256
            || reason.trim() != reason
            || reason.chars().any(char::is_control)
        {
            return Err("affordance disabled_reason must be canonical and bounded".to_string());
        }
    }
    Ok(())
}

fn validate_affordance_condition(condition: &Value, depth: usize) -> Result<(), String> {
    if depth > 1 {
        return Err("affordance eligibility exceeds maximum condition depth".to_string());
    }
    let fields = condition
        .as_object()
        .ok_or_else(|| "affordance eligibility condition must be a mapping".to_string())?;
    if fields.len() == 2 && fields.contains_key("field") && fields.contains_key("equals") {
        let field = fields["field"]
            .as_str()
            .ok_or_else(|| "affordance eligibility field must be a string".to_string())?;
        if field.is_empty()
            || field.len() > 256
            || field.trim() != field
            || field.chars().any(char::is_control)
        {
            return Err("affordance eligibility field must be canonical and bounded".to_string());
        }
        if !matches!(
            fields["equals"],
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
        ) {
            return Err("affordance eligibility equals value must be a JSON scalar".to_string());
        }
        return Ok(());
    }
    if fields.len() == 1 && fields.contains_key("all") {
        let terms = fields["all"]
            .as_array()
            .ok_or_else(|| "affordance eligibility all must be an array".to_string())?;
        if terms.is_empty() || terms.len() > 8 {
            return Err("affordance eligibility all must contain 1..=8 terms".to_string());
        }
        for term in terms {
            validate_affordance_condition(term, depth + 1)?;
        }
        return Ok(());
    }
    Err("affordance eligibility condition has unsupported fields".to_string())
}

pub fn affordance_eligibility(affordance: &Value, record: &Value) -> AffordanceEligibility {
    let visible = affordance
        .get("visible_when")
        .is_none_or(|condition| evaluate_affordance_condition(condition, record));
    let enabled = visible
        && affordance
            .get("enabled_when")
            .is_none_or(|condition| evaluate_affordance_condition(condition, record));
    AffordanceEligibility {
        visible,
        enabled,
        disabled_reason: (!enabled)
            .then(|| affordance.get("disabled_reason").and_then(Value::as_str))
            .flatten()
            .map(str::to_string),
    }
}

fn evaluate_affordance_condition(condition: &Value, record: &Value) -> bool {
    let Some(fields) = condition.as_object() else {
        return false;
    };
    if let (Some(field), Some(expected)) = (
        fields.get("field").and_then(Value::as_str),
        fields.get("equals"),
    ) {
        return field_path(record, field) == Some(expected);
    }
    fields
        .get("all")
        .and_then(Value::as_array)
        .is_some_and(|terms| {
            !terms.is_empty()
                && terms
                    .iter()
                    .all(|term| evaluate_affordance_condition(term, record))
        })
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ViewPresentation {
    #[serde(default)]
    pub chrome: Option<ViewChromePresentation>,
    #[serde(default)]
    pub background: Option<ViewBackgroundPresentation>,
    #[serde(default)]
    pub position: Option<ViewPositionPresentation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewChromePresentation {
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewBackgroundPresentation {
    Transparent,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ViewPositionPresentation {
    pub x: f32,
    pub y: f32,
}

impl ViewBinding {
    /// A visible error placeholder for a binding that failed to parse or
    /// validate — so the renderer shows *why* instead of "not embedded".
    fn degraded(view_ref: &str, reason: impl Into<String>) -> Self {
        Self {
            view_ref: Some(view_ref.to_string()),
            degraded: Some(reason.into()),
            ..Default::default()
        }
    }

    pub fn source(&self, channel: &str) -> Option<&SourceBinding> {
        self.sources.get(channel)
    }

    pub fn primary_source(&self) -> Option<(&str, &SourceBinding)> {
        self.sources
            .get_key_value("default")
            .map(|(channel, source)| (channel.as_str(), source))
            .or_else(|| {
                (self.sources.len() == 1)
                    .then(|| self.sources.first_key_value())
                    .flatten()
                    .map(|(channel, source)| (channel.as_str(), source))
            })
    }
}

/// Row-activation binding. The view names which affordance row activation
/// fires; that affordance reads `{record.<field>}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionBinding {
    #[serde(default)]
    pub change: Option<String>,
    #[serde(default)]
    pub activate: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldStateBinding {
    pub cursor_scope: FieldCursorScopeBinding,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldCursorScopeBinding {
    pub id: String,
    pub subject: Vec<String>,
}

impl FieldCursorScopeBinding {
    fn validate(&self) -> Result<(), String> {
        let mut chars = self.id.bytes();
        if self.id.len() > 64
            || !chars.next().is_some_and(|byte| byte.is_ascii_lowercase())
            || !chars.all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
            })
        {
            return Err("field cursor scope id must match [a-z][a-z0-9_-]{0,63}".to_string());
        }
        if self.subject.is_empty() || self.subject.len() > 16 {
            return Err("field cursor scope subject must contain 1..=16 bindings".to_string());
        }
        let mut seen = BTreeSet::new();
        for binding in &self.subject {
            let Some(path) = binding.strip_prefix("@facet:") else {
                return Err(format!(
                    "field cursor scope subject binding `{binding}` is not a facet binding"
                ));
            };
            if path.is_empty()
                || binding.len() > 256
                || binding.trim() != binding
                || binding.chars().any(char::is_control)
                || !seen.insert(binding)
            {
                return Err(
                    "field cursor scope subject bindings must be bounded and unique".to_string(),
                );
            }
        }
        Ok(())
    }
}

/// A singular transient input buffer declared on a view binding. Not a
/// facet, not a widget — a place keystrokes accumulate, view-local.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputBlock {
    /// Unique within the view (instance keying).
    pub id: String,
    /// Filter this ordinary View's Rust local projection without a source call.
    #[serde(default)]
    pub local_filter: bool,
    #[serde(default)]
    pub placeholder: Option<String>,
    /// Optional author label for the prompt's target strip; else derived
    /// from the bound submit target.
    #[serde(default)]
    pub target_label: Option<String>,
    /// LIVE: the buffer is a param to THIS view's own source.
    #[serde(default)]
    pub feeds: Option<InputFeeds>,
    /// Optional suggestion source (rows over a service).
    #[serde(default)]
    pub completion: Option<InputCompletion>,
    /// Optional inline `@`-mention source: substrate refs (items/threads/
    /// files) to mention mid-text, projected to {ref,label}. Distinct from
    /// `completion` (the line-start `/` command grammar).
    #[serde(default)]
    pub mentions: Option<InputMentions>,
    /// Enter behaviour: an affordance id, or the reserved `route` value.
    #[serde(default)]
    pub submit: Option<String>,
    /// Signed affordance that receives parsed slash-command tokens. The
    /// renderer discovers this role from the input binding; it never embeds a
    /// product ref or privileged endpoint for command execution.
    #[serde(default)]
    pub command_submit: Option<String>,
    /// Signed affordance that receives `{thread_id, command_type}` for the
    /// currently routed thread. As with every affordance, the view owns its
    /// exact execution target and parameter template.
    #[serde(default)]
    pub thread_control: Option<String>,
    /// Optional targeting capability: the input can retarget where its
    /// route-submit lands. Declares the *semantic capability* only — no
    /// physical keys (the central keymap owns those). Valid only on
    /// `submit: route` inputs (validated at binding parse).
    #[serde(default)]
    pub target: Option<InputTarget>,
}

/// The semantic targeting capability an input declares. Capability only —
/// no physical key bindings, no author-controlled slot toggles (the slot
/// set follows route semantics). `deny_unknown_fields` so that authoring
/// `keys:` or `include_new:` here degrades loudly instead of being dropped.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputTarget {
    pub cycle: InputTargetCycle,
}

/// The vocabulary the engine cycles the route over. A generic substrate
/// concept (like `rows`/`timeline` widget names), never a content ref.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputTargetCycle {
    /// Cycle the seat route over `[new conversation] + open chains`.
    RouteChains,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InputFeeds {
    /// Single-field feed: the source param the buffer writes. Optional when
    /// `fields` declares a cyclable set instead.
    #[serde(default)]
    pub param: String,
    /// A cyclable set of filter fields — the box feeds ONE at a time and a key
    /// cycles which is active. Empty → single-field via `param`.
    #[serde(default)]
    pub fields: Vec<FilterField>,
    #[serde(default)]
    pub debounce_ms: Option<u64>,
}

/// One field a live-filter box can target: the source param it feeds and an
/// optional label for the prompt strip (`filter by <label>…`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FilterField {
    pub param: String,
    #[serde(default)]
    pub label: Option<String>,
}

impl InputFeeds {
    /// Count of cyclable fields (0 when single-field via `param`).
    pub fn field_count(&self) -> usize {
        self.fields.len()
    }

    /// The source param fed at `index`: the cyclable field when declared, else
    /// the single `param`. `index` wraps, so callers needn't clamp.
    pub fn active_param(&self, index: usize) -> &str {
        if self.fields.is_empty() {
            &self.param
        } else {
            &self.fields[index % self.fields.len()].param
        }
    }

    /// The active field's prompt label, if any.
    pub fn active_label(&self, index: usize) -> Option<&str> {
        self.fields
            .get(index % self.fields.len().max(1))
            .and_then(|f| f.label.as_deref())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InputCompletion {
    #[serde(rename = "ref")]
    pub item_ref: String,
    #[serde(default)]
    pub collection: Option<String>,
}

/// An inline `@`-mention source: a refs collection projected to the inserted
/// reference and an optional hint label. Separate from `completion` (the
/// line-start `/` grammar) — mentions are inline and over substrate refs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InputMentions {
    #[serde(rename = "ref")]
    pub item_ref: String,
    #[serde(default)]
    pub collection: Option<String>,
    /// Source-record field whose value is inserted as the mention reference.
    pub reference: String,
    /// Optional source-record field shown in the completion hint.
    #[serde(default)]
    pub label: Option<String>,
}

/// The record array a `completion` source response projects to, pulled through
/// the input's declared `collection`. Absent/mismatched collection → no
/// records (fails closed), like mentions.
pub fn completion_records<'v>(completion: &InputCompletion, response: &'v Value) -> &'v [Value] {
    completion
        .collection
        .as_deref()
        .and_then(|path| field_path(response, path))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// Project a mentions source response into normalized `{ref,label}` records the
/// `@`-completion matchers consume: pull the collection, map each record's
/// declared `reference`/`label` fields. Records missing the ref field drop out.
pub fn project_mentions(mentions: &InputMentions, response: &Value) -> Vec<Value> {
    let records: &[Value] = mentions
        .collection
        .as_deref()
        .and_then(|path| field_path(response, path))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    records
        .iter()
        .filter_map(|record| {
            let reference = field_text(record, &mentions.reference)?;
            let mut obj = serde_json::Map::new();
            obj.insert("ref".to_string(), Value::String(reference));
            if let Some(label) = mentions
                .label
                .as_deref()
                .and_then(|field| field_text(record, field))
            {
                obj.insert("label".to_string(), Value::String(label));
            }
            Some(Value::Object(obj))
        })
        .collect()
}

/// The reserved `submit:` value meaning "dispatch through the engine's
/// existing route-fold" (the chat box).
pub const SUBMIT_ROUTE: &str = "route";

impl InputBlock {
    /// Whether `submit:` names the reserved engine route-fold path.
    pub fn submits_to_route(&self) -> bool {
        self.submit.as_deref() == Some(SUBMIT_ROUTE)
    }

    /// The affordance id `submit:` fires, if it is a content affordance
    /// (not the reserved `route` value, not absent).
    pub fn submit_affordance(&self) -> Option<&str> {
        match self.submit.as_deref() {
            Some(SUBMIT_ROUTE) | None => None,
            Some(id) => Some(id),
        }
    }

    /// A live-filter input: its buffer feeds one of its own source params and
    /// it has no submit target. The filter applies live (via `feeds`), so it is
    /// never "submitted" — Enter should activate the focused row, not submit,
    /// and the renderer composes it as a filter line above its widget rather
    /// than replacing the widget with a prompt.
    pub fn is_live_filter(&self) -> bool {
        (self.local_filter || self.feeds.is_some()) && self.submit.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceBinding {
    #[serde(rename = "ref")]
    pub item_ref: String,
    /// Optional renderer projection role. This selects how inert response
    /// data is presented; it never selects the executable source.
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default = "empty_object")]
    pub params: Value,
    /// Where the records are inside the source response (rows / timeline): a
    /// plain path to a record array, or a map form that turns an object's
    /// entries into records. Absent = the whole response is the record
    /// (key_value / text).
    #[serde(default)]
    pub collection: Option<CollectionBinding>,
    /// Optional response path to a bounded collection-coverage statement.
    /// This is presentation metadata, never proof of authority or absence.
    #[serde(default)]
    pub coverage: Option<String>,
    /// Per-channel liveness policy. When present it overrides the containing
    /// view's refresh rule for this source only.
    #[serde(default)]
    pub refresh: Value,
    /// Parameters whose values may be supplied by renderer state at fetch
    /// time. The signed source still owns the target and all other params.
    #[serde(default)]
    pub dynamic_parameters: Vec<String>,
    #[serde(default)]
    pub activation: SourceActivation,
    #[serde(default)]
    pub requires_project: bool,
    /// The result contract the view was written for, `ryeos.read.<name>/v<N>`.
    /// A response from another contract is refused whole: it reads as a failed
    /// source, never as rows the view was not written for.
    #[serde(default, deserialize_with = "deserialize_contract")]
    pub contract: Option<String>,
}

/// A source's declared result contract: the schema id a shared read envelope
/// names, `ryeos.read.<dotted name>/v<N>`.
fn deserialize_contract<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(contract) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let valid = contract.strip_prefix("ryeos.read.").is_some_and(|rest| {
        rest.split_once("/v").is_some_and(|(name, version)| {
            !name.is_empty()
                && name.split('.').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                })
                && !version.is_empty()
                && version.bytes().all(|b| b.is_ascii_digit())
        })
    });
    if !valid {
        return Err(serde::de::Error::custom(
            "contract must be a read schema id, `ryeos.read.<name>/v<N>`",
        ));
    }
    Ok(Some(contract))
}

/// Where a source's records are. A plain string is a path into the response:
/// an array gives one record per element (a single object is one detail
/// record where a section allows it). The object form names a path whose
/// value is a JSON object and gives one record per entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CollectionBinding {
    Path(String),
    Map(MapCollection),
}

/// The object form of a collection: each `(key, value)` entry of the object at
/// `path` becomes one record. An object value is the record with the key added
/// under `key_as`; a scalar value is the record `{ value, <key_as>: key }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapCollection {
    pub path: String,
    pub entries: MapEntries,
    #[serde(deserialize_with = "deserialize_field_name")]
    pub key_as: String,
}

/// The entry shapes a map collection may declare. Only `map` exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapEntries {
    Map,
}

fn deserialize_field_name<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let name = String::deserialize(deserializer)?;
    if name.is_empty() || name.contains('.') {
        return Err(serde::de::Error::custom(
            "key_as must be a non-empty field name without dots",
        ));
    }
    // A scalar entry is stored as `{ value, <key_as>: key }`: naming the key
    // `value` would overwrite the entry's own value with its key.
    if name == "value" {
        return Err(serde::de::Error::custom(
            "key_as may not be `value`: a scalar entry is stored under that name",
        ));
    }
    Ok(name)
}

/// A stated condition of a map collection's source, shown to the person as
/// signed wording. It is never an empty list posing as complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceRowState {
    /// The response has nothing at the collection path.
    NotReported,
    /// The response has a value at the path that is not an object.
    WrongShape,
    /// An entry already has a field named `key_as`; the source is refused.
    KeyCollision,
}

impl SourceRowState {
    /// The state code the signed coverage wording is keyed by.
    pub fn code(self) -> &'static str {
        match self {
            Self::NotReported => "not_reported",
            Self::WrongShape => "wrong_shape",
            Self::KeyCollision => "key_collision",
        }
    }
}

impl CollectionBinding {
    /// The response path the collection reads.
    pub fn path(&self) -> &str {
        match self {
            Self::Path(path) => path,
            Self::Map(map) => &map.path,
        }
    }

    /// The path when this is the plain-path form.
    pub fn as_plain(&self) -> Option<&str> {
        match self {
            Self::Path(path) => Some(path),
            Self::Map(_) => None,
        }
    }
}

/// The records a collection resolves to, borrowed from the response where the
/// response already holds them.
enum CollectionRows<'a> {
    Array(&'a [Value]),
    Detail(&'a Value),
    Entries(Vec<Value>),
    Empty,
}

/// An array entry that a path collection reads as `{ value: entry }`.
fn is_record_scalar(value: &Value) -> bool {
    matches!(value, Value::String(_) | Value::Number(_) | Value::Bool(_))
}

fn read_collection<'a>(
    spec: &CollectionBinding,
    response: &'a Value,
) -> (CollectionRows<'a>, Option<SourceRowState>) {
    match spec {
        CollectionBinding::Path(path) => match field_path(response, path) {
            // A JSON scalar entry (string, number, bool) becomes the record
            // `{ value }`, as a map collection's scalar entry does; objects,
            // nulls and nested arrays stay as they are.
            Some(Value::Array(records)) if records.iter().any(is_record_scalar) => (
                CollectionRows::Entries(
                    records
                        .iter()
                        .map(|record| {
                            if is_record_scalar(record) {
                                serde_json::json!({ "value": record })
                            } else {
                                record.clone()
                            }
                        })
                        .collect(),
                ),
                None,
            ),
            Some(Value::Array(records)) => (CollectionRows::Array(records), None),
            Some(value @ Value::Object(_)) => (CollectionRows::Detail(value), None),
            _ => (CollectionRows::Empty, None),
        },
        CollectionBinding::Map(map) => match field_path(response, &map.path) {
            None | Some(Value::Null) => (CollectionRows::Empty, Some(SourceRowState::NotReported)),
            Some(Value::Object(entries)) => {
                // Bytewise key order, whatever order the response arrived in.
                let mut keys: Vec<&String> = entries.keys().collect();
                keys.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
                let mut rows = Vec::with_capacity(keys.len());
                for key in keys {
                    let row = match &entries[key] {
                        Value::Object(fields) => {
                            if fields.contains_key(&map.key_as) {
                                return (CollectionRows::Empty, Some(SourceRowState::KeyCollision));
                            }
                            let mut row = fields.clone();
                            row.insert(map.key_as.clone(), Value::String(key.clone()));
                            Value::Object(row)
                        }
                        scalar => {
                            let mut row = serde_json::Map::new();
                            row.insert("value".to_owned(), scalar.clone());
                            row.insert(map.key_as.clone(), Value::String(key.clone()));
                            Value::Object(row)
                        }
                    };
                    rows.push(row);
                }
                (CollectionRows::Entries(rows), None)
            }
            Some(_) => (CollectionRows::Empty, Some(SourceRowState::WrongShape)),
        },
    }
}

/// The stated state of a map collection against a response, if it has one.
/// A plain path or no collection never has a state.
pub fn collection_state(
    collection: Option<&CollectionBinding>,
    response: &Value,
) -> Option<SourceRowState> {
    match collection {
        Some(spec @ CollectionBinding::Map(_)) => read_collection(spec, response).1,
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceActivation {
    #[default]
    Initial,
    OnDemand,
}

fn empty_object() -> Value {
    Value::Object(Default::default())
}

/// One section of a `sections` view: a titled projection over one named source
/// channel. Several sections may intentionally share one fetched response.
/// Sections share the host view's `affordances`; `activate` names which one a
/// row in this section fires (wired in a later increment).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SectionBinding {
    pub title: String,
    pub source_channel: String,
    #[serde(default)]
    pub collection: Option<CollectionBinding>,
    #[serde(default)]
    pub projection: Value,
    #[serde(default)]
    pub activate: Option<String>,
}

/// Flat field path lookup: `payload.delta` walks objects, never arrays.
pub fn field_path<'v>(record: &'v Value, path: &str) -> Option<&'v Value> {
    let mut current = record;
    for part in path.split('.') {
        current = current.get(part)?;
    }
    Some(current)
}

pub(crate) fn field_text(record: &Value, path: &str) -> Option<String> {
    let value = field_path(record, path)?;
    Some(match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    })
}

/// One projected record: the widget-facing shape for rows and timeline
/// entries. Degradation level zero is `raw` — always carried, so a
/// renderer can show the truth when projections are absent or partial.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectedRecord {
    pub primary: String,
    #[serde(default)]
    pub meta: Option<String>,
    #[serde(default)]
    pub tone: Option<String>,
    pub raw: Value,
}

/// Project one record through a `{primary, meta, tone}` projection block.
/// Missing projections degrade to compact raw JSON (or the record's
/// `event_type` when it is an event record), never error.
pub fn project_record(record: &Value, projection: &Value) -> ProjectedRecord {
    let primary = projection
        .get("primary")
        .and_then(Value::as_str)
        .and_then(|path| field_text(record, path))
        .unwrap_or_else(|| {
            // A declared projection that misses must NOT dump raw event JSON
            // into the view. Degrade to the record's `event_type` (its honest
            // kind) when it is an event; only non-event records (rows over a
            // service) fall back to compact JSON. The full record stays in
            // `raw` for an inspector.
            record
                .get("event_type")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| compact(record))
        });
    let meta = projection
        .get("meta")
        .and_then(Value::as_str)
        // A null field is no value: the row shows nothing rather than "null".
        .filter(|path| !matches!(field_path(record, path), Some(Value::Null)))
        .and_then(|path| field_text(record, path));
    let tone = project_tone(record, projection);
    ProjectedRecord {
        primary,
        meta,
        tone,
        raw: record.clone(),
    }
}

/// Map a record to a tone name via a `tone: {field, map, default, missing}`
/// projection block. Shared by rows/timeline (`project_record`) and the table
/// widget, so a table colours its rows by the same status→tone rule a rows view
/// would. Absent block / unmapped value → `None` (renderer's neutral).
pub fn project_tone(record: &Value, projection: &Value) -> Option<String> {
    let tone = projection.get("tone")?;
    let field = tone.get("field").and_then(Value::as_str)?;
    let Some(value) = field_text(record, field) else {
        return tone
            .get("missing")
            .and_then(Value::as_str)
            .map(str::to_string);
    };
    tone.get("map")
        .and_then(|map| map.get(&value))
        .and_then(Value::as_str)
        .or_else(|| tone.get("default").and_then(Value::as_str))
        .map(str::to_string)
}

/// What a table column holds. A client chooses font, dimming, alignment,
/// truncation and default width from the role; the view only names the field.
/// The set is closed because each role is a drawing choice, not a policy.
///
/// A graphical client draws every role. A terminal has no font or dimming, so
/// it keeps only what a character grid can show: right alignment for `count`,
/// truncation (middle for `id` and `ref`, from the left for `path`), the first
/// eight characters of a `hash`, and the status mark and word for `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnRole {
    /// Words in the body face; takes the room left over.
    #[default]
    Text,
    /// A thread or chain id: monospace, truncated in the middle.
    Id,
    /// An item ref: monospace, truncated in the middle, keeps the leaf.
    Ref,
    /// A file path: monospace, dim, truncated from the left.
    Path,
    /// A kind word, soft ink.
    Kind,
    /// A status word led by a dot in the row's tone, in one cell. A view with
    /// a status column draws no leading row dot.
    Status,
    /// A time, dim.
    Time,
    /// A number: right-aligned.
    Count,
    /// A digest: monospace, dim, first eight characters.
    Hash,
    /// A single quiet affordance.
    Action,
}

impl ColumnRole {
    /// The role an authored `role` word names; `None` for a word outside the
    /// closed set (the view kind schema refuses those before they get here).
    pub fn from_word(word: &str) -> Option<Self> {
        Some(match word {
            "text" => Self::Text,
            "id" => Self::Id,
            "ref" => Self::Ref,
            "path" => Self::Path,
            "kind" => Self::Kind,
            "status" => Self::Status,
            "time" => Self::Time,
            "count" => Self::Count,
            "hash" => Self::Hash,
            "action" => Self::Action,
            _ => return None,
        })
    }
}

/// One declared column of a `table` view: a header label and the record field
/// it projects. `projections.columns` is the ordered list.
#[derive(Debug, Clone, PartialEq)]
pub struct TableColumn {
    /// What the column holds; absent means `text`.
    pub role: ColumnRole,
    pub label: String,
    pub field: String,
    /// Optional per-column tone block — the same `{field, map, default,
    /// missing}` vocabulary as the row-level `projections.tone`, toning this
    /// column's cell independently of the row (e.g. a lineage column toned by
    /// `follow.display_state` while the row stays status-toned).
    pub tone: Option<Value>,
    /// Optional presentation: `tail_first` renders a `/`-pathed value
    /// leaf-first (`study ‹ directive:arc`), so right-truncation in a
    /// narrow cell keeps the segment that names the thing instead of the
    /// namespace boilerplate. `leaf` keeps only that final segment; `words`
    /// turns underscore-delimited wire values into display words; `time_date`
    /// renders a canonical timestamp as `14:32 · 15 Jul`; `time_relative`
    /// renders one from today as its time of day (`14:26`), one from the day
    /// before as the `yesterday` word of `labels`, and any other as
    /// `time_date` does. Days are counted in UTC.
    pub present: Option<String>,
    /// Authored display value used only when the projected field is absent or
    /// empty. This is presentation fallback, not synthesized record data.
    pub fallback: Option<String>,
    /// Authored words for raw values: a cell equal to a key here reads as its
    /// value (`directive_run` as `directive`). Applied before `present`, and
    /// `time_relative` reads its `yesterday` entry from the same map.
    pub labels: std::collections::BTreeMap<String, String>,
    /// Signed drop priority, `0..=15`: when a tile is too narrow, a column
    /// with a lower value leaves before one with a higher value. `None` when
    /// the column declares none, or the value is not an integer in range;
    /// the column then leaves by its role's default order.
    pub priority: Option<u8>,
}

/// The largest signed column priority the view kind schema admits.
pub const COLUMN_PRIORITY_MAX: u8 = 15;

/// Optional structural projection for a hierarchy-aware table. The source owns
/// semantic ancestry; the client owns indentation, connectors, and local folds.
#[derive(Debug, Clone, PartialEq)]
pub struct TableHierarchy {
    pub id: String,
    pub parent: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TableHierarchyRow {
    pub source_index: usize,
    pub key: String,
    /// Whether each ancestor has a later sibling. Renderers use these booleans
    /// to continue vertical guide lines without receiving authored glyphs.
    pub ancestor_continues: Vec<bool>,
    pub is_last: bool,
    pub has_children: bool,
    pub collapsed: bool,
}

/// Apply a column's declared presentation to a projected cell.
/// `tail_first` flips a pathed value so the leaf leads and the namespace
/// trails — the readable half survives right-truncation. Unknown or
/// inapplicable presentations pass the cell through untouched.
pub(crate) fn present_cell(
    cell: &str,
    present: Option<&str>,
    now_ms: u64,
    labels: &std::collections::BTreeMap<String, String>,
) -> String {
    if let Some(word) = labels.get(cell) {
        return word.clone();
    }
    match present {
        Some("time_relative") => present_time_relative(cell, now_ms, labels)
            .or_else(|| present_time_date(cell))
            .unwrap_or_else(|| cell.to_string()),
        Some("tail_first") => match cell.rsplit_once('/') {
            Some((prefix, leaf)) if !leaf.is_empty() => format!("{leaf} ‹ {prefix}"),
            _ => cell.to_string(),
        },
        Some("leaf") => cell
            .rsplit_once('/')
            .map(|(_, leaf)| leaf)
            .filter(|leaf| !leaf.is_empty())
            .unwrap_or(cell)
            .to_string(),
        Some("words") => cell.replace('_', " "),
        Some("time_date") => present_time_date(cell).unwrap_or_else(|| cell.to_string()),
        _ => cell.to_string(),
    }
}

/// The time of day of a timestamp from today, or the `yesterday` word for one
/// from the day before. `None` for any other day, an unparsable value or no
/// known clock (`now_ms` of zero), which then read as `time_date`.
fn present_time_relative(
    value: &str,
    now_ms: u64,
    labels: &std::collections::BTreeMap<String, String>,
) -> Option<String> {
    if now_ms == 0 {
        return None;
    }
    let (date, time) = value.split_once('T')?;
    let mut parts = date.split('-');
    let year = parts.next()?.parse::<i64>().ok()?;
    let month = parts.next()?.parse::<i64>().ok()?;
    let day = parts.next()?.parse::<i64>().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let hour = time.get(..2)?.parse::<u8>().ok()?;
    let minute = time.get(3..5)?.parse::<u8>().ok()?;
    if time.as_bytes().get(2) != Some(&b':') || hour > 23 || minute > 59 {
        return None;
    }
    // Days since the epoch for a civil date (proleptic Gregorian).
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let then_day = era * 146_097 + day_of_era - 719_468;
    let now_day = i64::try_from(now_ms / 86_400_000).ok()?;
    match now_day - then_day {
        0 => Some(format!("{hour:02}:{minute:02}")),
        1 => labels.get("yesterday").cloned(),
        _ => None,
    }
}

fn present_time_date(value: &str) -> Option<String> {
    let (date, time) = value.split_once('T')?;
    let mut date = date.split('-');
    let year = date.next()?;
    let month_number = date.next()?;
    let day_text = date.next()?;
    if date.next().is_some()
        || year.len() != 4
        || !year.bytes().all(|byte| byte.is_ascii_digit())
        || day_text.len() != 2
        || !day_text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let month = match month_number {
        "01" => "Jan",
        "02" => "Feb",
        "03" => "Mar",
        "04" => "Apr",
        "05" => "May",
        "06" => "Jun",
        "07" => "Jul",
        "08" => "Aug",
        "09" => "Sep",
        "10" => "Oct",
        "11" => "Nov",
        "12" => "Dec",
        _ => return None,
    };
    let day = day_text.parse::<u8>().ok()?;
    if !(1..=31).contains(&day) {
        return None;
    }
    let clock = time.get(..5)?;
    let clock = clock.as_bytes();
    if clock.get(2) != Some(&b':')
        || ![clock[0], clock[1], clock[3], clock[4]]
            .into_iter()
            .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let hour = value.get(11..13)?.parse::<u8>().ok()?;
    let minute = value.get(14..16)?.parse::<u8>().ok()?;
    if hour > 23 || minute > 59 {
        return None;
    }
    Some(format!("{hour:02}:{minute:02} · {day} {month}"))
}

/// The columns a `table` view declares — `projections.columns`, each
/// `{label, field, role?, priority?, tone?, present?, fallback?}` (label defaults to the field
/// path). A column missing a field is skipped; absent `columns` → empty (the
/// table renders headerless).
pub fn table_columns(binding: &ViewBinding) -> Vec<TableColumn> {
    binding
        .projections
        .get("columns")
        .and_then(Value::as_array)
        .map(|cols| {
            cols.iter()
                .filter_map(|col| {
                    let field = col.get("field").and_then(Value::as_str)?;
                    let label = col.get("label").and_then(Value::as_str).unwrap_or(field);
                    Some(TableColumn {
                        role: col
                            .get("role")
                            .and_then(Value::as_str)
                            .and_then(ColumnRole::from_word)
                            .unwrap_or_default(),
                        label: label.to_string(),
                        field: field.to_string(),
                        tone: col.get("tone").cloned(),
                        present: col
                            .get("present")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        fallback: col
                            .get("fallback")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        priority: col
                            .get("priority")
                            .and_then(Value::as_u64)
                            .and_then(|priority| u8::try_from(priority).ok())
                            .filter(|priority| *priority <= COLUMN_PRIORITY_MAX),
                        labels: col
                            .get("labels")
                            .and_then(Value::as_object)
                            .map(|words| {
                                words
                                    .iter()
                                    .filter_map(|(raw, word)| {
                                        Some((raw.clone(), word.as_str()?.to_string()))
                                    })
                                    .collect()
                            })
                            .unwrap_or_default(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Parse the optional generic table hierarchy declaration:
/// `projections.hierarchy: {id, parent}`.
pub fn table_hierarchy(binding: &ViewBinding) -> Option<TableHierarchy> {
    let hierarchy = binding.projections.get("hierarchy")?;
    Some(TableHierarchy {
        id: hierarchy.get("id")?.as_str()?.to_string(),
        parent: hierarchy.get("parent")?.as_str()?.to_string(),
    })
}

/// Resolve a hierarchy declaration into visible pre-order rows. Parent links
/// may arrive in any source order; missing parents become roots, cycles degrade
/// to additional roots, and local folds are keyed by stable authored ids.
pub fn table_hierarchy_rows(
    binding: &ViewBinding,
    records: &[Value],
    collapsed_rows: &BTreeSet<String>,
) -> Option<Vec<TableHierarchyRow>> {
    let hierarchy = table_hierarchy(binding)?;
    let ids = records
        .iter()
        .enumerate()
        .map(|(index, record)| {
            field_text(record, &hierarchy.id).unwrap_or_else(|| format!("index:{index}"))
        })
        .collect::<Vec<_>>();
    let by_id = ids
        .iter()
        .enumerate()
        .map(|(index, id)| (id.clone(), index))
        .collect::<BTreeMap<_, _>>();
    let mut children = vec![Vec::<usize>::new(); records.len()];
    let mut roots = Vec::new();
    for (index, record) in records.iter().enumerate() {
        let parent = field_text(record, &hierarchy.parent).filter(|parent| !parent.is_empty());
        match parent.and_then(|parent| by_id.get(&parent).copied()) {
            Some(parent_index) if parent_index != index => children[parent_index].push(index),
            _ => roots.push(index),
        }
    }

    // This local DFS keeps its immutable graph inputs and two accumulators
    // explicit; packaging them would obscure which state recursion mutates.
    fn mark_hidden_descendants(
        index: usize,
        children: &[Vec<usize>],
        visited: &mut BTreeSet<usize>,
    ) {
        if !visited.insert(index) {
            return;
        }
        for child in children[index].iter().copied() {
            mark_hidden_descendants(child, children, visited);
        }
    }

    fn visit(
        index: usize,
        is_last: bool,
        ancestors: &[bool],
        ids: &[String],
        children: &[Vec<usize>],
        collapsed_rows: &BTreeSet<String>,
        visited: &mut BTreeSet<usize>,
        out: &mut Vec<TableHierarchyRow>,
    ) {
        if !visited.insert(index) {
            return;
        }
        let key = ids[index].clone();
        let collapsed = collapsed_rows.contains(&key);
        out.push(TableHierarchyRow {
            source_index: index,
            key,
            ancestor_continues: ancestors.to_vec(),
            is_last,
            has_children: !children[index].is_empty(),
            collapsed,
        });
        if collapsed {
            for child in children[index].iter().copied() {
                mark_hidden_descendants(child, children, visited);
            }
            return;
        }
        let mut next_ancestors = ancestors.to_vec();
        next_ancestors.push(!is_last);
        let child_count = children[index].len();
        for (position, child) in children[index].iter().copied().enumerate() {
            visit(
                child,
                position + 1 == child_count,
                &next_ancestors,
                ids,
                children,
                collapsed_rows,
                visited,
                out,
            );
        }
    }

    let mut out = Vec::with_capacity(records.len());
    let mut visited = BTreeSet::new();
    let root_count = roots.len();
    for (position, root) in roots.into_iter().enumerate() {
        visit(
            root,
            position + 1 == root_count,
            &[],
            &ids,
            &children,
            collapsed_rows,
            &mut visited,
            &mut out,
        );
    }
    // A component with no root is cyclic. Keep it inspectable as a separate
    // root instead of dropping it or recursing forever.
    for index in 0..records.len() {
        if !visited.contains(&index) {
            visit(
                index,
                true,
                &[],
                &ids,
                &children,
                collapsed_rows,
                &mut visited,
                &mut out,
            );
        }
    }
    Some(out)
}

/// Fields a rows/table view exposes when a row is expanded in place. The
/// vocabulary is content-owned (`projections.expand.fields`), while Rust only
/// knows "field label/value lines".
pub fn expand_fields(binding: &ViewBinding) -> Vec<String> {
    expand_fields_from_projection(&binding.projections)
}

pub fn expand_fields_from_projection(projection: &Value) -> Vec<String> {
    projection
        .get("expand")
        .and_then(|expand| expand.get("fields"))
        .and_then(Value::as_array)
        .map(|fields| {
            fields
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub fn expanded_detail(record: &Value, fields: &[String]) -> Vec<(String, String)> {
    fields
        .iter()
        .filter_map(|field| Some((field.clone(), field_text(record, field)?)))
        .collect()
}

/// Pull the source collection named by a view binding. Rows, tables, and
/// timelines all share this source shape; projection decides how each record
/// is rendered after collection selection.
pub fn source_collection<'a>(
    binding: &ViewBinding,
    response: &'a Value,
) -> std::borrow::Cow<'a, [Value]> {
    use std::borrow::Cow;
    let source = binding.primary_source().map(|(_, source)| source);
    // A shared read envelope carries its own rows; no per-view path is needed,
    // and a failed answer draws none.
    if let Some(envelope) = super::read_envelope::read_envelope(response)
        && (source.is_none_or(|source| source.collection.is_none())
            || matches!(
                envelope.state,
                super::read_envelope::EnvelopeCoverageState::Failed
                    | super::read_envelope::EnvelopeCoverageState::Unavailable
            ))
    {
        return Cow::Borrowed(envelope.records());
    }
    let Some(spec) = source.and_then(|source| source.collection.as_ref()) else {
        return Cow::Borrowed(&[]);
    };
    match read_collection(spec, response).0 {
        CollectionRows::Array(records) => Cow::Borrowed(records),
        CollectionRows::Entries(rows) => Cow::Owned(rows),
        CollectionRows::Detail(_) | CollectionRows::Empty => Cow::Borrowed(&[]),
    }
}

/// The rows a source holds beyond the shared row limit. `total` is how many
/// rows exist; the first `limit` of them (array order, or key byte order for a
/// map) are the ones kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowCut {
    pub limit: usize,
    pub total: usize,
}

/// `source_collection` with the shared row limit applied alike to an array and
/// a map. Returns the kept rows and, when rows were cut, the cut.
pub fn source_collection_limited<'a>(
    binding: &ViewBinding,
    response: &'a Value,
    limit: Option<usize>,
) -> (std::borrow::Cow<'a, [Value]>, Option<RowCut>) {
    use std::borrow::Cow;
    let rows = source_collection(binding, response);
    match limit {
        Some(limit) if rows.len() > limit => {
            let total = rows.len();
            let kept = match rows {
                Cow::Borrowed(rows) => Cow::Borrowed(&rows[..limit]),
                Cow::Owned(mut rows) => {
                    rows.truncate(limit);
                    Cow::Owned(rows)
                }
            };
            (kept, Some(RowCut { limit, total }))
        }
        _ => (rows, None),
    }
}

/// The cut, if any, the shared row limit makes to a section's rows.
pub fn section_row_cut(
    section: &SectionBinding,
    response: &Value,
    limit: Option<usize>,
) -> Option<RowCut> {
    let limit = limit?;
    let total = source_collection_for_section(section, response).len();
    (total > limit).then_some(RowCut { limit, total })
}

/// The cut, if any, the shared row limit makes to a binding's primary source.
pub fn source_row_cut(
    binding: &ViewBinding,
    response: &Value,
    limit: Option<usize>,
) -> Option<RowCut> {
    source_collection_limited(binding, response, limit).1
}

pub fn project_record_for_binding(binding: &ViewBinding, record: &Value) -> ProjectedRecord {
    let default_projection = binding
        .projections
        .get("default")
        .cloned()
        .unwrap_or_else(|| binding.projections.clone());
    project_record(record, &default_projection)
}

/// One projected table row: a cell per column (in column order), the per-cell
/// tones (parallel to `cells`; `None` where the column declares no tone or
/// the record misses its field), the row tone, and the raw record kept for
/// affordance interpolation.
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedTableRow {
    pub cells: Vec<String>,
    pub cell_tones: Vec<Option<String>>,
    pub tone: Option<String>,
    pub raw: Value,
}

/// Project a table source response: pull the collection (same shape as
/// `project_records`), then one cell per declared column. Row tone reuses the
/// shared `projections.tone` block; a column's own `tone` block tones its
/// cell through the same `project_tone` rules. Missing or empty cells use the
/// column's authored display fallback when present, otherwise an empty string.
pub fn project_table(
    binding: &ViewBinding,
    response: &Value,
    columns: &[TableColumn],
    now_ms: u64,
) -> Vec<ProjectedTableRow> {
    source_collection(binding, response)
        .iter()
        .map(|record| project_table_record(binding, record, columns, now_ms))
        .collect()
}

pub fn project_table_record(
    binding: &ViewBinding,
    record: &Value,
    columns: &[TableColumn],
    now_ms: u64,
) -> ProjectedTableRow {
    ProjectedTableRow {
        cells: columns
            .iter()
            .map(|col| {
                let cell = field_text(record, &col.field)
                    .filter(|cell| !cell.is_empty())
                    .or_else(|| col.fallback.clone())
                    .unwrap_or_default();
                present_cell(&cell, col.present.as_deref(), now_ms, &col.labels)
            })
            .collect(),
        cell_tones: columns
            .iter()
            .map(|col| {
                let tone = col.tone.as_ref()?;
                project_tone(record, &serde_json::json!({ "tone": tone }))
            })
            .collect(),
        tone: project_tone(record, &binding.projections),
        raw: record.clone(),
    }
}

/// Project a rows source response: pull the collection, apply the binding's
/// record projection — degradation is the v0, not an error path.
pub fn project_records(binding: &ViewBinding, response: &Value) -> Vec<ProjectedRecord> {
    source_collection(binding, response)
        .iter()
        .map(|record| project_record_for_binding(binding, record))
        .collect()
}

/// Project one section's source response into records, applying the section's
/// single projection.
/// A section with a `collection` is a list source: one row per record. A
/// section without one is a *detail* source: the whole response is a single
/// record — one row — so a sections view can carry a singular status line
/// (e.g. node status) beside its list sections.
pub fn project_section(section: &SectionBinding, response: &Value) -> Vec<ProjectedRecord> {
    project_section_limited(section, response, None)
}

/// `project_section` with the shared row limit applied.
pub fn project_section_limited(
    section: &SectionBinding,
    response: &Value,
    limit: Option<usize>,
) -> Vec<ProjectedRecord> {
    source_collection_for_section(section, response)
        .iter()
        .take(limit.unwrap_or(usize::MAX))
        .map(|record| project_record(record, &section.projection))
        .collect()
}

pub fn source_collection_for_section<'a>(
    section: &SectionBinding,
    response: &'a Value,
) -> Vec<std::borrow::Cow<'a, Value>> {
    use std::borrow::Cow;
    if let Some(envelope) = super::read_envelope::read_envelope(response)
        && (section.collection.is_none()
            || matches!(
                envelope.state,
                super::read_envelope::EnvelopeCoverageState::Failed
                    | super::read_envelope::EnvelopeCoverageState::Unavailable
            ))
    {
        return envelope.records().iter().map(Cow::Borrowed).collect();
    }
    match section.collection.as_ref() {
        // A `collection` path selects a sub-value of the response. An array is a
        // list source (one row per element); a single object is a detail source
        // (one row) — so a section can read a nested record (e.g. a thread's
        // `result`) out of a larger inspect response. A null/scalar (e.g.
        // `result` before the thread finishes) degrades to no rows, never a
        // raw-JSON dump — which is what projecting the whole response through a
        // missing path would otherwise produce. The map form gives one row per
        // entry; its stated conditions come from `collection_state`.
        Some(spec) => match read_collection(spec, response).0 {
            CollectionRows::Array(records) => records.iter().map(Cow::Borrowed).collect(),
            CollectionRows::Detail(value) => vec![Cow::Borrowed(value)],
            CollectionRows::Entries(rows) => rows.into_iter().map(Cow::Owned).collect(),
            CollectionRows::Empty => Vec::new(),
        },
        None => vec![Cow::Borrowed(response)],
    }
}

/// Project a key_value detail: `projections.detail` is a list of field
/// paths; absent fields are skipped (degrade, don't error).
pub fn project_detail(binding: &ViewBinding, response: &Value) -> Vec<(String, String)> {
    let Some(fields) = binding.projections.get("detail").and_then(Value::as_array) else {
        // Degradation: flatten top-level fields of the response.
        if let Value::Object(map) = response {
            return map
                .iter()
                .map(|(k, v)| (k.clone(), compact_value(v)))
                .collect();
        }
        return vec![("value".to_string(), compact(response))];
    };
    fields
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|path| Some((path.to_string(), field_text(response, path)?)))
        .collect()
}

/// Resolve `@facet:<key>[.<subfield>…]` references in source params
/// against the seat fold — the explicit-reference grammar: params pull
/// facets visibly, never inherit them implicitly.
pub fn resolve_params(params: &Value, facet_lookup: impl Fn(&str) -> Option<Value>) -> Value {
    resolve_params_dyn(params, &facet_lookup)
}

fn resolve_params_dyn(params: &Value, facet_lookup: &dyn Fn(&str) -> Option<Value>) -> Value {
    match params {
        Value::String(s) => {
            if let Some(rest) = s.strip_prefix("@facet:") {
                // An optional trailing `|<default>` makes the reference
                // DEFAULTING: when the facet is absent, resolve to the literal
                // default instead of null. A bare `@facet:x` stays REQUIRED —
                // an unresolved one is null, which suppresses the fetch (right
                // for `thread_id` on an inspect source). A defaulting one keeps
                // an unset OPTIONAL param (e.g. a list filter) from suppressing
                // the whole list; an empty default (`@facet:x|`) resolves to ""
                // which a service reads as "no filter".
                let (spec, default) = match rest.split_once('|') {
                    Some((spec, default)) => (spec, Some(default)),
                    None => (rest, None),
                };
                // Facet keys themselves contain dots (`input.route`), so
                // try every dot-prefix as the key, longest first; the
                // remainder is a field path into the facet value.
                let dots: Vec<usize> = spec
                    .char_indices()
                    .filter_map(|(i, c)| (c == '.').then_some(i))
                    .collect();
                let mut candidates: Vec<&str> = vec![spec];
                candidates.extend(dots.iter().rev().map(|&i| &spec[..i]));
                for candidate in candidates {
                    if let Some(found) = try_facet(candidate, spec, facet_lookup) {
                        return found;
                    }
                }
                match default {
                    Some(default) => Value::String(default.to_string()),
                    None => Value::Null,
                }
            } else {
                params.clone()
            }
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), resolve_params_dyn(v, facet_lookup)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| resolve_params_dyn(v, facet_lookup))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn try_facet(key: &str, full: &str, facet_lookup: &dyn Fn(&str) -> Option<Value>) -> Option<Value> {
    let value = facet_lookup(key)?;
    let rest = full.strip_prefix(key)?;
    let rest = rest.strip_prefix('.').unwrap_or(rest);
    if rest.is_empty() {
        return Some(value);
    }
    field_path(&value, rest).cloned()
}

fn compact(value: &Value) -> String {
    let text = compact_value(value);
    let mut chars = text.chars();
    let prefix: String = chars.by_ref().take(117).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        text
    }
}

fn compact_value(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// A payload producer: what fires an affordance binding. Validation and
/// substitution are namespaced by producer, never on the affordance alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Producer {
    /// Row selection — supplies `{record.<field>}` from the row's record.
    Selection,
    /// An input buffer submit — supplies `{value}` (the buffer text).
    Input,
    /// Parsed command grammar tokens supplied by the shared shell. This is a
    /// producer namespace, not permission to select an execution target: the
    /// signed surface affordance still owns the exact target and template.
    Tokens,
}

impl Producer {
    fn namespace(self) -> &'static str {
        match self {
            Producer::Selection => "record",
            Producer::Input => "value",
            Producer::Tokens => "tokens",
        }
    }

    /// Whether this producer can supply the namespaced placeholder name
    /// (`record.<field>` or `value`).
    fn supplies(self, placeholder: &str) -> bool {
        match self {
            Producer::Selection => placeholder
                .strip_prefix("record.")
                .is_some_and(|rest| !rest.is_empty()),
            Producer::Input => placeholder == "value",
            Producer::Tokens => matches!(placeholder, "tokens" | "arguments"),
        }
    }
}

/// One produced payload, the source of a substitution. `Selection` carries
/// the row's raw record (read as `{record.<field>}`); `Input` carries the
/// buffer text (read as `{value}`).
#[derive(Debug, Clone, PartialEq)]
pub enum Payload<'a> {
    Selection(&'a Value),
    Input(&'a str),
    Tokens {
        tokens: &'a [String],
        arguments: &'a Value,
    },
}

impl Payload<'_> {
    /// Resolve a namespaced placeholder name into a value, or Null if the
    /// producer cannot supply it.
    fn resolve(&self, placeholder: &str) -> Value {
        match self {
            Payload::Selection(record) => placeholder
                .strip_prefix("record.")
                .and_then(|field| field_path(record, field).cloned())
                .unwrap_or(Value::Null),
            Payload::Input(text) => {
                if placeholder == "value" {
                    Value::String((*text).to_string())
                } else {
                    Value::Null
                }
            }
            Payload::Tokens { tokens, arguments } => match placeholder {
                "tokens" => serde_json::to_value(tokens).unwrap_or(Value::Null),
                "arguments" => (*arguments).clone(),
                _ => Value::Null,
            },
        }
    }
}

/// Substitute whole-string namespaced `{record.<field>}` / `{value}`
/// placeholders in a template value from a produced payload. Single-field
/// substitution only — no interpolation inside larger strings, no logic;
/// anything richer belongs in the source service.
pub fn substitute_payload(template: &Value, payload: &Payload) -> Value {
    match template {
        Value::String(s) => {
            if let Some(name) = s.strip_prefix('{').and_then(|rest| rest.strip_suffix('}')) {
                payload.resolve(name)
            } else {
                template.clone()
            }
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), substitute_payload(v, payload)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| substitute_payload(v, payload))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Validate, at binding resolution, that every placeholder an affordance
/// reads can be supplied by the producer firing it. Fails closed: an
/// unsuppliable placeholder returns Err. `@facet:` refs are not
/// placeholders and are ignored (resolved against the seat fold).
pub fn validate_affordance_placeholders(
    affordance: &Value,
    producer: Producer,
) -> Result<(), String> {
    let mut bad: Option<String> = None;
    if let Some(invoke) = affordance.get("invoke") {
        for field in ["value", "merge", "args"] {
            if let Some(target) = invoke.get(field) {
                visit_placeholders(target, &mut |placeholder| {
                    if bad.is_none() && !producer.supplies(placeholder) {
                        bad = Some(placeholder.to_string());
                    }
                });
            }
        }
    }
    match bad {
        Some(placeholder) => Err(format!(
            "placeholder {{{placeholder}}} cannot be supplied by the `{}` producer",
            producer.namespace()
        )),
        None => Ok(()),
    }
}

/// Walk a template value, invoking `f` with each whole-string `{…}`
/// placeholder name (braces stripped). `@facet:` strings are not
/// placeholders and are skipped.
fn visit_placeholders(template: &Value, f: &mut dyn FnMut(&str)) {
    match template {
        Value::String(s) => {
            if let Some(name) = s.strip_prefix('{').and_then(|rest| rest.strip_suffix('}')) {
                f(name);
            }
        }
        Value::Object(map) => map.values().for_each(|v| visit_placeholders(v, f)),
        Value::Array(items) => items.iter().for_each(|v| visit_placeholders(v, f)),
        _ => {}
    }
}

/// Parse error: `input.feeds.param` names a source param the source
/// already declares. One writer per source param.
pub fn feeds_param_collision(binding: &ViewBinding) -> Option<String> {
    let feeds = binding.input.as_ref()?.feeds.as_ref()?;
    let declares = binding.sources.values().any(|source| {
        source
            .params
            .as_object()
            .is_some_and(|params| params.contains_key(&feeds.param))
    });
    declares.then(|| feeds.param.clone())
}

fn source_contract_error(binding: &ViewBinding) -> Option<String> {
    if let Some(input) = binding.input.as_ref().filter(|input| input.local_filter) {
        if binding.local_projection.is_none() {
            return Some("input.local_filter requires an ordinary local_projection View".into());
        }
        if input.feeds.is_some()
            || input.completion.is_some()
            || input.mentions.is_some()
            || input.submit.is_some()
            || input.command_submit.is_some()
            || input.thread_control.is_some()
            || input.target.is_some()
        {
            return Some("input.local_filter cannot compose source feeds, network suggestions, submission or route controls".into());
        }
    }
    if binding.local_projection.is_some() {
        if !matches!(binding.widget.as_str(), "rows" | "table") {
            return Some("local_projection requires a rows or table widget".into());
        }
        if !binding.sources.is_empty() || binding.facet.is_some() || !binding.sections.is_empty() {
            return Some(
                "local_projection cannot compose executable sources, facets or sections".into(),
            );
        }
    }
    if binding.widget == "field" && binding.sources.is_empty() {
        return Some("field views require at least one named source".to_string());
    }
    for channel in binding.sources.keys() {
        if channel.is_empty()
            || channel.len() > 64
            || channel.trim() != channel
            || channel.chars().any(|ch| ch.is_control() || ch == '/')
        {
            return Some(format!("invalid source channel '{channel}'"));
        }
    }
    for section in &binding.sections {
        if !binding.sources.contains_key(&section.source_channel) {
            return Some(format!(
                "section '{}' references unknown source channel '{}'",
                section.title, section.source_channel
            ));
        }
    }
    if let Some(field_state) = &binding.field_state {
        if binding.widget != "field" {
            return Some("field_state is valid only on field views".to_string());
        }
        if let Err(error) = field_state.cursor_scope.validate() {
            return Some(error);
        }
        if !binding
            .sources
            .values()
            .any(|source| value_contains_exact_string(&source.params, "@field:cursor"))
        {
            return Some(
                "field cursor scope requires a source cursor parameter bound to @field:cursor"
                    .to_string(),
            );
        }
    }
    if let Some(input) = &binding.input {
        for (field, expected_producer, affordance_id) in [
            ("command_submit", "tokens", input.command_submit.as_deref()),
            (
                "thread_control",
                "selection",
                input.thread_control.as_deref(),
            ),
        ] {
            let Some(affordance_id) = affordance_id else {
                continue;
            };
            let Some(affordance) = binding
                .affordances
                .iter()
                .find(|entry| entry.get("id").and_then(Value::as_str) == Some(affordance_id))
            else {
                return Some(format!(
                    "input {field} references unknown affordance '{affordance_id}'"
                ));
            };
            if affordance.get("producer").and_then(Value::as_str) != Some(expected_producer) {
                return Some(format!(
                    "input {field} affordance '{affordance_id}' must declare producer: {expected_producer}"
                ));
            }
        }
    }
    None
}

#[cfg(test)]
mod local_projection_contract_tests {
    use super::*;

    #[test]
    fn local_projection_is_closed_and_never_an_executable_source() {
        let binding: ViewBinding = serde_json::from_value(serde_json::json!({
            "widget":"rows", "local_projection":"launcher",
        }))
        .unwrap();
        assert!(source_contract_error(&binding).is_none());
        assert!(
            serde_json::from_value::<ViewBinding>(serde_json::json!({
                "widget":"rows", "local_projection":"runtime:anything",
            }))
            .is_err()
        );
        for payload in [
            serde_json::json!({"widget":"text", "local_projection":"launcher"}),
            serde_json::json!({"widget":"rows", "local_projection":"launcher", "facet":"selection"}),
            serde_json::json!({"widget":"rows", "local_projection":"launcher", "sources":{"default":{"ref":"service:test/read"}}}),
            serde_json::json!({"widget":"rows", "local_projection":"shortcuts", "sections":[{"title":"x","source_channel":"default","collection":"rows","projection":{}}]}),
        ] {
            let binding: ViewBinding = serde_json::from_value(payload).unwrap();
            assert!(source_contract_error(&binding).is_some());
        }
    }

    #[test]
    fn local_filter_is_explicit_and_cannot_contact_or_retarget_a_source() {
        let valid = serde_json::json!({"widget":"rows","local_projection":"launcher","input":{"id":"query","local_filter":true}});
        let binding: ViewBinding = serde_json::from_value(valid.clone()).unwrap();
        assert!(source_contract_error(&binding).is_none());
        assert!(binding.input.as_ref().unwrap().is_live_filter());
        let mut missing_projection = valid.clone();
        missing_projection
            .as_object_mut()
            .unwrap()
            .remove("local_projection");
        assert!(
            source_contract_error(&serde_json::from_value(missing_projection).unwrap()).is_some()
        );
        for (field, value) in [
            ("feeds", serde_json::json!({"param":"query"})),
            (
                "completion",
                serde_json::json!({"ref":"service:test/suggestions"}),
            ),
            (
                "mentions",
                serde_json::json!({"ref":"service:test/mentions","reference":"ref"}),
            ),
            ("submit", serde_json::json!("route")),
            ("command_submit", serde_json::json!("commands")),
            ("thread_control", serde_json::json!("control")),
            ("target", serde_json::json!({"cycle":"route_chains"})),
        ] {
            let mut payload = valid.clone();
            payload["input"][field] = value;
            assert!(
                source_contract_error(&serde_json::from_value(payload).unwrap()).is_some(),
                "{field}"
            );
        }
        assert!(
            serde_json::from_value::<ViewBinding>(
                serde_json::json!({"widget":"rows","input":{"id":"query","local_filter":"true"}})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<ViewBinding>(
                serde_json::json!({"widget":"rows","input":{"id":"query","mode":"live_filter"}})
            )
            .is_err()
        );
    }

    #[test]
    fn a_column_priority_is_read_only_when_it_is_an_integer_in_range() {
        let binding: ViewBinding = serde_json::from_value(serde_json::json!({
            "widget": "table",
            "projections": {"columns": [
                {"field": "a", "priority": 0},
                {"field": "b", "priority": 15},
                {"field": "c", "priority": 16},
                {"field": "d", "priority": -1},
                {"field": "e", "priority": "3"},
                {"field": "f", "priority": 2.5},
                {"field": "g"}
            ]}
        }))
        .unwrap();
        let priorities: Vec<Option<u8>> = table_columns(&binding)
            .iter()
            .map(|column| column.priority)
            .collect();
        assert_eq!(
            priorities,
            [Some(0), Some(15), None, None, None, None, None]
        );
    }

    #[test]
    fn authored_view_kind_composes_and_types_local_projection_and_filter() {
        let schema: Value = serde_yaml::from_str(include_str!(
            "../../../../../bundles/ryeos-ui/.ryeos/node/engine/kinds/view/view.kind-schema.yaml"
        ))
        .unwrap();
        let fields = schema["composer_config"]["fields"].as_array().unwrap();
        let projection = fields
            .iter()
            .find(|field| field["name"] == "local_projection")
            .unwrap();
        assert_eq!(projection["strategy"], "replace_root_last");
        assert_eq!(projection["expect_value_type"], "string");
        assert_eq!(
            schema["composed_value_contract"]["optional"]["local_projection"]["enum"],
            serde_json::json!(["launcher", "shortcuts", "session_details"])
        );
        assert_eq!(
            schema["composed_value_contract"]["optional"]["input"]["contract"]["optional"]["local_filter"]
                ["prim"],
            "boolean"
        );
    }
}

fn value_contains_exact_string(value: &Value, needle: &str) -> bool {
    match value {
        Value::String(value) => value == needle,
        Value::Array(values) => values
            .iter()
            .any(|value| value_contains_exact_string(value, needle)),
        Value::Object(values) => values
            .values()
            .any(|value| value_contains_exact_string(value, needle)),
        _ => false,
    }
}

/// Semantic validation: a `target:` declaration is only meaningful on an
/// input that `submit: route` (the route is the thing it retargets).
/// Returns a degradation reason when an input declares `target` without
/// route submit — so the binding degrades visibly rather than declaring a
/// capability that can never act. (Thread-capability of the route is a
/// *runtime* property checked in the reducer, not here.)
pub fn target_without_route_error(binding: &ViewBinding) -> Option<String> {
    let input = binding.input.as_ref()?;
    if input.target.is_some() && !input.submits_to_route() {
        return Some(format!(
            "input '{}' declares target: but submit is not 'route'",
            input.id
        ));
    }
    None
}

/// The closed set of `refresh:` rule keys a view may declare. A view refetches
/// on a facet write (`on_facet`) or a hint (`on_hint`). `on_hint` may be a
/// single hint kind or a list of hint kinds. View-level `after_invoke`
/// re-observes sources after settlement; it never retries the invocation.
pub const REFRESH_KEYS: &[&str] = &["on_facet", "on_hint", "after_invoke"];

/// Returns a degradation reason when a `refresh:` rule is not the closed
/// mapping grammar. Shape, keys, and values all fail visibly; an authored
/// scalar or malformed trigger must never become a silently inert liveness
/// policy.
pub fn refresh_keys_error(binding: &ViewBinding) -> Option<String> {
    let rule_error = |scope: &str, refresh: &Value, view_level: bool| {
        if refresh.is_null() {
            return None;
        }
        let Some(object) = refresh.as_object() else {
            return Some(format!("invalid {scope} refresh: expected a mapping"));
        };
        let unknown = object
            .keys()
            .filter(|key| !REFRESH_KEYS.contains(&key.as_str()))
            .cloned()
            .collect::<Vec<_>>();
        if !unknown.is_empty() {
            return Some(format!(
                "invalid {scope} refresh key(s) {}; expected one of: {}",
                unknown.join(", "),
                REFRESH_KEYS.join(", ")
            ));
        }
        if let Some(value) = object.get("after_invoke")
            && (!view_level || !value.is_boolean())
        {
            return Some(format!(
                "invalid {scope} refresh.after_invoke: only a view-level boolean is supported"
            ));
        }
        if object
            .get("on_facet")
            .is_some_and(|value| value.as_str().is_none_or(str::is_empty))
        {
            return Some(format!(
                "invalid {scope} refresh.on_facet: expected a non-empty string"
            ));
        }
        if let Some(value) = object.get("on_hint") {
            let valid = value.as_str().is_some_and(|value| !value.is_empty())
                || value.as_array().is_some_and(|values| {
                    !values.is_empty()
                        && values
                            .iter()
                            .all(|value| value.as_str().is_some_and(|value| !value.is_empty()))
                });
            if !valid {
                return Some(format!(
                    "invalid {scope} refresh.on_hint: expected a non-empty string or list of non-empty strings"
                ));
            }
        }
        None
    };
    if let Some(error) = rule_error("view binding", &binding.refresh, true) {
        return Some(error);
    }
    for (channel, source) in &binding.sources {
        if let Some(error) = rule_error(&format!("source '{channel}'"), &source.refresh, false) {
            return Some(error);
        }
    }
    None
}

/// A parsed affordance invocation — the closed grammar bound producers can
/// trigger. `Ui` writes a seat facet (value replaces, merge folds into
/// the existing facet value); `Rye` dispatches command tokens through
/// the one daemon path.
#[derive(Debug, Clone, PartialEq)]
pub enum AffordanceInvoke {
    /// Move to the next (or previous) view set of the active set's sequence.
    Step {
        forward: bool,
    },
    OpenSavedViewSet {
        template: Value,
    },
    SaveActiveViewSet {
        context: Value,
        persist_affordance: String,
    },
    SaveParticularViewSet {
        context: Value,
        persist_affordance: String,
    },
    SaveActiveSurface {
        context: Value,
        persist_affordance: String,
    },
    SaveParticularSurface {
        context: Value,
        persist_affordance: String,
    },
    Ui {
        facet: String,
        value: Option<Value>,
        merge: Option<Value>,
        /// Optional view ref to open AFTER the facet write, in one activation.
        /// Lets a row drill in — e.g. write `input.route.{thread,chain_root}`
        /// then open the braid lens — which the facet/rye grammar alone can't
        /// compose. Applied post-write so the opened view's fetch resolves
        /// against the just-written facet. Single-lens: replaces the center.
        open_view: Option<String>,
        /// Step INTO the opened view rather than swap to it: the leaving view
        /// and the facet context it read are pushed onto the lens stack so a
        /// later pop restores them. This is the debugger step-in — walking the
        /// execution tree down a level with a return path — vs the flat swap a
        /// bare `open_view` performs. Only meaningful with `open_view` set on a
        /// single-lens surface.
        drill: bool,
    },
    Rye {
        tokens: Vec<String>,
        args: Value,
        /// Optional success-notice template (`{result.<field>}` placeholders,
        /// rendered against the invocation outcome), carried from the
        /// affordance's `notice:` and surfaced when the invocation succeeds.
        notice: Option<String>,
    },
    /// Signed service affordance with bound arguments. The effective content
    /// is useful for local validation and presentation, but the renderer sends
    /// only the affordance coordinate and produced record; the daemon resolves
    /// this target again from the compiled session binding.
    Service {
        item_ref: String,
        args: Value,
        /// Optional success-notice template (`{result.<field>}` placeholders,
        /// rendered against the invocation outcome), carried from the
        /// affordance's `notice:` and surfaced when the invocation succeeds.
        notice: Option<String>,
    },
}

/// Parse an affordance's `invoke` block, substituting namespaced
/// placeholders from the produced payload. Validation runs at binding
/// resolution: an affordance whose placeholders the producer cannot supply
/// resolves to None (fails closed). Unknown planes also degrade to None.
pub fn resolve_affordance_invoke(
    affordance: &Value,
    producer: Producer,
    payload: &Payload,
) -> Option<AffordanceInvoke> {
    if validate_affordance_placeholders(affordance, producer).is_err() {
        return None;
    }
    let invoke = affordance.get("invoke")?;
    match invoke.get("plane").and_then(Value::as_str)? {
        "ui" => {
            if let Some(operation) = invoke.get("operation") {
                // Presence selects the closed composition-operation grammar.
                // Malformed operations must not fall through to facet writes.
                let operation = operation.as_str()?;
                // A step names no value: it moves within the active set's
                // sequence, in the Surface's list order.
                match operation {
                    "step_forward" => return Some(AffordanceInvoke::Step { forward: true }),
                    "step_back" => return Some(AffordanceInvoke::Step { forward: false }),
                    _ => {}
                }
                let template = invoke.get("value")?;
                if has_unresolved_placeholder(template, payload) {
                    return None;
                }
                let value = substitute_payload(template, payload);
                return match operation {
                    "open_saved_view_set" => {
                        Some(AffordanceInvoke::OpenSavedViewSet { template: value })
                    }
                    "save_active_view_set" => {
                        let companion = invoke.get("persist_affordance")?.as_str()?;
                        if companion.is_empty()
                            || companion.trim() != companion
                            || companion.chars().any(char::is_control)
                        {
                            return None;
                        }
                        Some(AffordanceInvoke::SaveActiveViewSet {
                            context: value,
                            persist_affordance: companion.to_owned(),
                        })
                    }
                    "save_particular_view_set" => {
                        let companion = invoke.get("persist_affordance")?.as_str()?;
                        if companion.is_empty()
                            || companion.trim() != companion
                            || companion.chars().any(char::is_control)
                        {
                            return None;
                        }
                        Some(AffordanceInvoke::SaveParticularViewSet {
                            context: value,
                            persist_affordance: companion.to_owned(),
                        })
                    }
                    "save_active_surface" | "save_particular_surface" => {
                        let companion = invoke.get("persist_affordance")?.as_str()?;
                        if companion.is_empty()
                            || companion.trim() != companion
                            || companion.chars().any(char::is_control)
                        {
                            return None;
                        }
                        if operation == "save_active_surface" {
                            Some(AffordanceInvoke::SaveActiveSurface {
                                context: value,
                                persist_affordance: companion.to_owned(),
                            })
                        } else {
                            Some(AffordanceInvoke::SaveParticularSurface {
                                context: value,
                                persist_affordance: companion.to_owned(),
                            })
                        }
                    }
                    _ => None,
                };
            }
            // Facet writes are local state replacement/merge operations. A
            // missing runtime value must refuse the activation so it cannot
            // erase valid routing state with null. Service arguments differ:
            // their signed service schema owns required-vs-optional fields.
            for field in ["value", "merge"] {
                if invoke
                    .get(field)
                    .is_some_and(|template| has_unresolved_placeholder(template, payload))
                {
                    return None;
                }
            }
            Some(AffordanceInvoke::Ui {
                facet: invoke.get("facet").and_then(Value::as_str)?.to_string(),
                value: invoke
                    .get("value")
                    .map(|value| substitute_payload(value, payload)),
                merge: invoke
                    .get("merge")
                    .map(|merge| substitute_payload(merge, payload)),
                open_view: invoke
                    .get("open_view")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                drill: invoke
                    .get("drill")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            })
        }
        "rye" => {
            // A `ref:` selects the signed service-affordance form; otherwise
            // this is grammar-token dispatch. Neither executable target is
            // serialized in a renderer request.
            // The success-notice template is rendered later against the result
            // outcome (`{result.<field>}`), so it is carried raw, not
            // payload-substituted here.
            let notice = invoke
                .get("notice")
                .and_then(Value::as_str)
                .map(str::to_string);
            if let Some(item_ref) = invoke.get("ref").and_then(Value::as_str) {
                Some(AffordanceInvoke::Service {
                    item_ref: item_ref.to_string(),
                    args: invoke
                        .get("args")
                        .map(|args| substitute_payload(args, payload))
                        .unwrap_or(Value::Null),
                    notice,
                })
            } else {
                Some(AffordanceInvoke::Rye {
                    tokens: invoke
                        .get("tokens")?
                        .as_array()?
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect(),
                    args: invoke
                        .get("args")
                        .map(|args| substitute_payload(args, payload))
                        .unwrap_or(Value::Null),
                    notice,
                })
            }
        }
        _ => None,
    }
}

fn has_unresolved_placeholder(template: &Value, payload: &Payload) -> bool {
    let mut unresolved = false;
    visit_placeholders(template, &mut |placeholder| {
        unresolved |= payload.resolve(placeholder).is_null();
    });
    unresolved
}

/// Index of resolved view bindings by ref, parsed from the effective
/// surface's embedded `views` map (daemon embeds them at session time).
pub fn views_from_surface(effective_surface: Option<&Value>) -> BTreeMap<String, ViewBinding> {
    let mut out = BTreeMap::new();
    let Some(views) = effective_surface
        .and_then(|s| s.get("views"))
        .and_then(Value::as_object)
    else {
        return out;
    };
    for (view_ref, value) in views {
        // Degrade honestly: a binding that fails to parse or validate
        // becomes a visible error placeholder carrying the reason — never
        // a silent disappearance that surfaces as "not embedded".
        let binding = match serde_json::from_value::<ViewBinding>(value.clone()) {
            Ok(mut binding) => {
                // One writer per source param: a `feeds.param` colliding
                // with a declared source param fails closed, but visibly.
                if let Some(param) = feeds_param_collision(&binding) {
                    ViewBinding::degraded(
                        view_ref,
                        format!(
                            "input feeds.param '{param}' collides with a declared source param"
                        ),
                    )
                } else if let Some(reason) = source_contract_error(&binding) {
                    ViewBinding::degraded(view_ref, reason)
                } else if let Some(reason) = target_without_route_error(&binding) {
                    ViewBinding::degraded(view_ref, reason)
                } else if let Some(reason) = refresh_keys_error(&binding) {
                    ViewBinding::degraded(view_ref, reason)
                } else {
                    binding.view_ref = Some(view_ref.clone());
                    binding
                }
            }
            Err(e) => ViewBinding::degraded(view_ref, format!("invalid view binding: {e}")),
        };
        out.insert(view_ref.clone(), binding);
    }
    let mut declared = BTreeMap::<String, Vec<String>>::new();
    let mut divergent = BTreeSet::new();
    for binding in out.values() {
        let Some(scope) = binding
            .field_state
            .as_ref()
            .map(|state| &state.cursor_scope)
        else {
            continue;
        };
        match declared.get(&scope.id) {
            Some(subject) if subject != &scope.subject => {
                divergent.insert(scope.id.clone());
            }
            Some(_) => {}
            None => {
                declared.insert(scope.id.clone(), scope.subject.clone());
            }
        }
    }
    for binding in out.values_mut() {
        if let Some(scope) = binding
            .field_state
            .as_ref()
            .map(|state| &state.cursor_scope)
            && divergent.contains(&scope.id)
        {
            let view_ref = binding
                .view_ref
                .clone()
                .unwrap_or_else(|| "view".to_string());
            *binding = ViewBinding::degraded(
                &view_ref,
                format!(
                    "field cursor scope `{}` has divergent subject declarations",
                    scope.id
                ),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn field_cursor_scope_is_strict_and_requires_a_cursor_bound_field_source() {
        let valid: ViewBinding = serde_json::from_value(json!({
            "widget": "field",
            "sources": {
                "execution": {
                    "ref": "service:test/field",
                    "params": {"cursor": "@field:cursor"}
                }
            },
            "field_state": {
                "cursor_scope": {
                    "id": "solve-replay",
                    "subject": ["@facet:selection.thread_id"]
                }
            }
        }))
        .unwrap();
        assert!(source_contract_error(&valid).is_none());

        let mut no_cursor = valid.clone();
        no_cursor.sources.get_mut("execution").unwrap().params = json!({});
        assert!(
            source_contract_error(&no_cursor)
                .unwrap()
                .contains("@field:cursor")
        );

        let mut malformed = valid;
        malformed.field_state.as_mut().unwrap().cursor_scope.subject =
            vec!["selection.thread_id".to_string()];
        assert!(
            source_contract_error(&malformed)
                .unwrap()
                .contains("facet binding")
        );
    }

    #[test]
    fn one_scope_id_cannot_claim_divergent_subjects_on_the_same_surface() {
        let views = views_from_surface(Some(&json!({
            "views": {
                "view:test/one": {
                    "widget": "field",
                    "sources": {"default": {
                        "ref": "service:test/one",
                        "params": {"cursor": "@field:cursor"}
                    }},
                    "field_state": {"cursor_scope": {
                        "id": "shared",
                        "subject": ["@facet:selection.thread_id"]
                    }}
                },
                "view:test/two": {
                    "widget": "field",
                    "sources": {"default": {
                        "ref": "service:test/two",
                        "params": {"cursor": "@field:cursor"}
                    }},
                    "field_state": {"cursor_scope": {
                        "id": "shared",
                        "subject": ["@facet:selection.definition_digest"]
                    }}
                }
            }
        })));
        assert!(views.values().all(|binding| {
            binding
                .degraded
                .as_deref()
                .is_some_and(|reason| reason.contains("divergent subject declarations"))
        }));
    }

    fn threads_binding() -> ViewBinding {
        serde_json::from_value(json!({
            "widget": "rows",
            "sources": { "default": { "ref": "service:threads/list", "params": {"limit": 200}, "collection": "rows" } },
            "projections": {
                "primary": "item_ref",
                "meta": "status",
                "tone": { "field": "status", "map": {"failed": "danger"}, "default": "neutral" }
            }
        }))
        .unwrap()
    }

    #[test]
    fn project_table_per_column_tone_is_independent_of_row_tone() {
        let binding: ViewBinding = serde_json::from_value(json!({
            "widget": "table",
            "sources": { "default": { "ref": "service:threads/list", "collection": "rows" } },
            "projections": {
                "columns": [
                    { "label": "thread", "field": "thread_id" },
                    { "label": "follow", "field": "follow.role",
                      "tone": { "field": "follow.display_state",
                                "map": { "suspended": "warn", "resumed": "good" } } }
                ],
                "tone": { "field": "status", "map": { "failed": "danger" }, "default": "neutral" }
            }
        }))
        .unwrap();
        let response = json!({ "schema": "ryeos.read.threads.list/v1", "coverage": { "state": "observed", "reason": "projection_locator_not_exhaustive" }, "rows": [
            { "thread_id": "T-ab", "status": "running",
              "follow": { "role": "suspended_parent", "display_state": "suspended" } },
            { "thread_id": "T-cd", "status": "failed" }
        ]});
        let columns = table_columns(&binding);
        let rows = project_table(&binding, &response, &columns, 0);

        // Follow row: row tone from status (neutral default), follow CELL warn.
        assert_eq!(rows[0].tone.as_deref(), Some("neutral"));
        assert_eq!(rows[0].cell_tones, vec![None, Some("warn".to_string())]);

        // Non-follow row: no follow fact and no `missing:` declared → the
        // cell stays untoned; the row tone still comes from status.
        assert_eq!(rows[1].tone.as_deref(), Some("danger"));
        assert_eq!(rows[1].cell_tones, vec![None, None]);
    }

    #[test]
    fn table_presentation_is_content_authored_and_preserves_raw_records() {
        let binding: ViewBinding = serde_json::from_value(json!({
            "widget": "table",
            "sources": { "default": { "ref": "service:example/list", "collection": "items" } },
            "projections": {
                "columns": [
                    { "label": "item", "field": "item_ref", "present": "leaf" },
                    { "label": "project", "field": "project.name", "fallback": "node" },
                    { "label": "lineage", "field": "follow.display_state", "present": "words" },
                    { "label": "created", "field": "created_at", "present": "time_date" }
                ]
            }
        }))
        .unwrap();
        let record = json!({
            "item_ref": "surface:ryeos/lens",
            "project": { "name": "" },
            "follow": { "display_state": "resume_queued" },
            "created_at": "2026-07-15T14:32:18Z"
        });
        let columns = table_columns(&binding);
        let rows = project_table(&binding, &json!({ "items": [record.clone()] }), &columns, 0);

        assert_eq!(
            rows[0].cells,
            ["lens", "node", "resume queued", "14:32 · 15 Jul"]
        );
        assert_eq!(rows[0].raw, record);
    }

    #[test]
    fn a_column_reads_authored_words_and_relative_days() {
        let words: std::collections::BTreeMap<String, String> = [
            ("directive_run".to_string(), "directive".to_string()),
            ("yesterday".to_string(), "yesterday".to_string()),
        ]
        .into();
        // 2026-11-12T14:40:00Z
        let now = 1_794_494_400_000;
        assert_eq!(
            present_cell("directive_run", Some("words"), now, &words),
            "directive"
        );
        assert_eq!(
            present_cell("tool_run", Some("words"), now, &words),
            "tool run"
        );
        let relative =
            |value: &str, now: u64| present_cell(value, Some("time_relative"), now, &words);
        assert_eq!(relative("2026-11-12T09:12:00Z", now), "09:12");
        assert_eq!(relative("2026-11-11T23:59:00Z", now), "yesterday");
        assert_eq!(relative("2026-11-10T08:00:00Z", now), "08:00 · 10 Nov");
        // No known clock: the date form.
        assert_eq!(relative("2026-11-12T09:12:00Z", 0), "09:12 · 12 Nov");
    }

    fn map_binding(collection: Value) -> ViewBinding {
        serde_json::from_value(json!({
            "widget": "rows",
            "sources": { "default": { "ref": "service:x", "collection": collection } },
            "projections": {"primary": "name"},
        }))
        .unwrap()
    }

    fn map_form() -> Value {
        json!({"path": "by_name", "entries": "map", "key_as": "name"})
    }

    #[test]
    fn map_collection_makes_a_row_per_object_entry_in_key_byte_order() {
        let binding = map_binding(map_form());
        let response = json!({"by_name": {
            "b": {"size": 2}, "B": {"size": 1}, "a": {"size": 3}
        }});
        let rows = source_collection(&binding, &response);
        let names: Vec<_> = rows.iter().map(|r| r["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["B", "a", "b"]);
        assert_eq!(rows[0], json!({"size": 1, "name": "B"}));
        assert_eq!(
            collection_state(
                binding.primary_source().unwrap().1.collection.as_ref(),
                &response
            ),
            None
        );
    }

    #[test]
    fn map_collection_scalar_entries_appear_under_value() {
        let binding = map_binding(map_form());
        let response = json!({"by_name": {"x": 1, "y": "two"}});
        let rows = source_collection(&binding, &response);
        assert_eq!(rows[0], json!({"value": 1, "name": "x"}));
        assert_eq!(rows[1], json!({"value": "two", "name": "y"}));
    }

    fn path_binding() -> ViewBinding {
        serde_json::from_value(json!({
            "widget": "rows",
            "sources": {"default": {"ref": "service:vault/list", "collection": "secrets"}},
        }))
        .unwrap()
    }

    #[test]
    fn a_path_arrays_scalar_entries_appear_under_value_and_objects_stay() {
        let binding = path_binding();
        let response =
            json!({"secrets": ["A_KEY", 7, true, null, [1], {"name": "n"}, {"value": "own"}]});
        let rows = source_collection(&binding, &response);
        assert_eq!(
            rows.to_vec(),
            vec![
                json!({"value": "A_KEY"}),
                json!({"value": 7}),
                json!({"value": true}),
                // Null and a nested array stay as they are.
                Value::Null,
                json!([1]),
                // An object is the record, even one with its own `value`.
                json!({"name": "n"}),
                json!({"value": "own"}),
            ]
        );
    }

    #[test]
    fn a_path_array_of_objects_is_read_as_it_is() {
        let binding = path_binding();
        let response = json!({"secrets": [{"name": "a"}, {"name": "b"}]});
        let rows = source_collection(&binding, &response);
        assert!(matches!(rows, std::borrow::Cow::Borrowed(_)), "no copy");
        assert_eq!(
            rows.to_vec(),
            vec![json!({"name": "a"}), json!({"name": "b"})]
        );
    }

    #[test]
    fn map_collection_absent_path_is_not_reported() {
        let binding = map_binding(map_form());
        let response = json!({"other": {}});
        assert!(source_collection(&binding, &response).is_empty());
        let collection = binding.primary_source().unwrap().1.collection.as_ref();
        assert_eq!(
            collection_state(collection, &response).map(SourceRowState::code),
            Some("not_reported")
        );
    }

    #[test]
    fn a_map_key_may_not_be_named_value() {
        let binding = |key_as: &str| {
            serde_json::from_value::<CollectionBinding>(
                json!({"path": "items", "entries": "map", "key_as": key_as}),
            )
        };
        assert!(binding("name").is_ok());
        assert!(binding("value").is_err());
    }

    #[test]
    fn a_source_contract_is_a_read_schema_id() {
        let source = |contract: serde_json::Value| {
            serde_json::from_value::<SourceBinding>(
                json!({"ref": "service:test/rows", "contract": contract}),
            )
        };
        assert_eq!(
            source(json!("ryeos.read.node.journal/v1"))
                .unwrap()
                .contract
                .as_deref(),
            Some("ryeos.read.node.journal/v1")
        );
        for bad in [
            "node.journal/v1",
            "ryeos.read./v1",
            "ryeos.read.node.journal",
            "ryeos.read.node.journal/v",
            "ryeos.read.Node/v1",
            "ryeos.read.node..journal/v1",
        ] {
            assert!(source(json!(bad)).is_err(), "{bad} is refused");
        }
        assert!(
            serde_json::from_value::<SourceBinding>(json!({"ref": "service:test/rows"}))
                .unwrap()
                .contract
                .is_none()
        );
    }

    #[test]
    fn map_collection_non_object_is_wrong_shape() {
        let binding = map_binding(map_form());
        let collection = binding.primary_source().unwrap().1.collection.as_ref();
        for value in [json!([1]), json!("s"), json!(3)] {
            let response = json!({ "by_name": value });
            assert!(source_collection(&binding, &response).is_empty());
            assert_eq!(
                collection_state(collection, &response).map(SourceRowState::code),
                Some("wrong_shape")
            );
        }
    }

    #[test]
    fn map_collection_key_collision_refuses_the_source() {
        let binding = map_binding(map_form());
        let response = json!({"by_name": {"a": {"size": 1}, "b": {"name": "own"}}});
        assert!(source_collection(&binding, &response).is_empty());
        let collection = binding.primary_source().unwrap().1.collection.as_ref();
        assert_eq!(
            collection_state(collection, &response).map(SourceRowState::code),
            Some("key_collision")
        );
        // The response itself is untouched: the entry's own field survives.
        assert_eq!(response["by_name"]["b"]["name"], "own");
    }

    #[test]
    fn map_collection_form_is_closed() {
        let parse = |value: Value| serde_json::from_value::<SourceBinding>(value);
        let source = |collection: Value| json!({"ref": "service:x", "collection": collection});
        assert!(parse(source(map_form())).is_ok());
        assert!(parse(source(json!("threads"))).is_ok());
        assert!(
            parse(source(
                json!({"path": "a", "entries": "map", "key_as": "k", "extra": 1})
            ))
            .is_err()
        );
        assert!(
            parse(source(
                json!({"path": "a", "entries": "list", "key_as": "k"})
            ))
            .is_err()
        );
        assert!(parse(source(json!({"path": "a", "entries": "map"}))).is_err());
        assert!(parse(source(json!({"path": "a", "entries": "map", "key_as": ""}))).is_err());
    }

    #[test]
    fn plain_string_collection_is_unchanged() {
        let binding = map_binding(json!("threads"));
        let response = json!({"threads": [{"name": "a"}], "n": {"name": "z"}});
        assert_eq!(source_collection(&binding, &response).len(), 1);
        let collection = binding.primary_source().unwrap().1.collection.as_ref();
        assert_eq!(collection_state(collection, &json!({})), None);
        assert_eq!(
            collection.and_then(CollectionBinding::as_plain),
            Some("threads")
        );
    }

    #[test]
    fn section_map_collection_projects_entry_rows() {
        let section: SectionBinding = serde_json::from_value(json!({
            "title": "t", "source_channel": "default",
            "collection": map_form(), "projection": {"primary": "name"}
        }))
        .unwrap();
        let rows = project_section(&section, &json!({"by_name": {"k": {"v": 1}}}));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].primary, "k");
    }

    fn limited_rows(
        binding: &ViewBinding,
        response: &Value,
        limit: usize,
    ) -> (Vec<Value>, Option<RowCut>) {
        let (rows, cut) = source_collection_limited(binding, response, Some(limit));
        (rows.into_owned(), cut)
    }

    #[test]
    fn row_limit_leaves_arrays_below_and_at_the_limit_whole() {
        let binding = map_binding(json!("rows"));
        let response = json!({"rows": [{"name": "a"}, {"name": "b"}, {"name": "c"}]});
        let (rows, cut) = limited_rows(&binding, &response, 4);
        assert_eq!((rows.len(), cut), (3, None));
        let (rows, cut) = limited_rows(&binding, &response, 3);
        assert_eq!((rows.len(), cut), (3, None));
    }

    #[test]
    fn row_limit_cuts_an_array_and_says_how_many_exist() {
        let binding = map_binding(json!("rows"));
        let response = json!({"rows": [{"name": "a"}, {"name": "b"}, {"name": "c"}]});
        let (rows, cut) = limited_rows(&binding, &response, 2);
        assert_eq!(rows, vec![json!({"name": "a"}), json!({"name": "b"})]);
        assert_eq!(cut, Some(RowCut { limit: 2, total: 3 }));
    }

    #[test]
    fn row_limit_cuts_a_map_after_key_byte_order() {
        let binding = map_binding(map_form());
        let response = json!({"by_name": {"d": {}, "b": {}, "a": {}, "C": {}, "c": {}}});
        let (rows, cut) = limited_rows(&binding, &response, 3);
        let names: Vec<_> = rows.iter().map(|r| r["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["C", "a", "b"]);
        assert_eq!(cut, Some(RowCut { limit: 3, total: 5 }));
        let (rows, cut) = limited_rows(&binding, &response, 5);
        assert_eq!((rows.len(), cut), (5, None));
    }

    #[test]
    fn row_limit_applies_to_sections_and_no_limit_keeps_everything() {
        let section: SectionBinding = serde_json::from_value(json!({
            "title": "t", "source_channel": "default",
            "collection": "rows", "projection": {"primary": "name"}
        }))
        .unwrap();
        let response = json!({"rows": [{"name": "a"}, {"name": "b"}, {"name": "c"}]});
        assert_eq!(
            project_section_limited(&section, &response, Some(2)).len(),
            2
        );
        assert_eq!(project_section_limited(&section, &response, None).len(), 3);
        assert_eq!(
            section_row_cut(&section, &response, Some(2)),
            Some(RowCut { limit: 2, total: 3 })
        );
        assert_eq!(section_row_cut(&section, &response, Some(3)), None);
    }

    fn envelope_response(state: &str) -> Value {
        json!({
            "schema": "ryeos.read.test.rows/v1", "as_of": "t", "revision": "rev1:a",
            "coverage": {"state": state, "reason": null},
            "rows": [{"name": "a"}, {"name": "b"}],
            "page": {"next_cursor": null, "total": 2, "total_basis": "exact"},
            "signers": {}
        })
    }

    #[test]
    fn an_envelope_source_reads_its_rows_without_a_collection_path() {
        let binding: ViewBinding = serde_json::from_value(json!({
            "widget": "rows",
            "sources": { "default": { "ref": "service:x" } },
        }))
        .unwrap();
        let response = envelope_response("observed");
        assert_eq!(source_collection(&binding, &response).len(), 2);
        // The older shape with no path still yields nothing.
        assert!(source_collection(&binding, &json!({"rows": [{}]})).is_empty());
        // A failed answer draws no rows.
        assert!(source_collection(&binding, &envelope_response("failed")).is_empty());
    }

    #[test]
    fn an_envelope_source_obeys_the_shared_row_limit() {
        let binding: ViewBinding = serde_json::from_value(json!({
            "widget": "rows",
            "sources": { "default": { "ref": "service:x" } },
        }))
        .unwrap();
        let response = envelope_response("complete");
        let (rows, cut) = source_collection_limited(&binding, &response, Some(1));
        assert_eq!(rows.len(), 1);
        assert_eq!(cut, Some(RowCut { limit: 1, total: 2 }));
    }

    #[test]
    fn a_section_without_a_path_reads_envelope_rows_and_a_record_is_one_row() {
        let section: SectionBinding = serde_json::from_value(json!({
            "title": "t", "source_channel": "default", "projection": {"primary": "name"}
        }))
        .unwrap();
        assert_eq!(
            project_section(&section, &envelope_response("complete")).len(),
            2
        );
        assert!(project_section(&section, &envelope_response("failed")).is_empty());
        let one = json!({
            "schema": "ryeos.read.test.one/v1", "revision": "r",
            "coverage": {"state": "complete"}, "record": {"name": "solo"}
        });
        let rows = project_section(&section, &one);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].primary, "solo");
    }

    #[test]
    fn invalid_time_date_presentation_keeps_the_authored_value() {
        assert_eq!(
            present_cell("not-a-timestamp", Some("time_date"), 0, &Default::default()),
            "not-a-timestamp"
        );
        assert_eq!(
            present_cell(
                "2026-07-15T29:88:00Z",
                Some("time_date"),
                0,
                &Default::default()
            ),
            "2026-07-15T29:88:00Z"
        );
    }

    #[test]
    fn table_hierarchy_orders_children_and_folds_by_stable_id() {
        let binding: ViewBinding = serde_json::from_value(json!({
            "widget": "table",
            "sources": { "default": { "ref": "service:example/tree", "collection": "threads" } },
            "projections": {
                "hierarchy": { "id": "thread_id", "parent": "tree.parent_thread_id" },
                "columns": [{ "label": "execution", "field": "item_ref" }]
            }
        }))
        .unwrap();
        // Deliberately not pre-ordered: hierarchy projection owns structure.
        let records = json!([
            { "thread_id": "child-b", "item_ref": "b", "tree": { "parent_thread_id": "root" } },
            { "thread_id": "root", "item_ref": "root", "tree": {} },
            { "thread_id": "grandchild", "item_ref": "g", "tree": { "parent_thread_id": "child-a" } },
            { "thread_id": "child-a", "item_ref": "a", "tree": { "parent_thread_id": "root" } }
        ]);
        let records = records.as_array().unwrap();
        let rows = table_hierarchy_rows(&binding, records, &BTreeSet::new()).unwrap();
        assert_eq!(
            rows.iter().map(|row| row.key.as_str()).collect::<Vec<_>>(),
            ["root", "child-b", "child-a", "grandchild"]
        );
        assert!(rows[0].has_children);
        assert!(!rows[1].is_last);
        assert!(rows[2].is_last);
        assert_eq!(rows[3].ancestor_continues, [false, false]);

        let collapsed = BTreeSet::from(["root".to_string()]);
        let rows = table_hierarchy_rows(&binding, records, &collapsed).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key, "root");
        assert!(rows[0].collapsed);
    }

    #[test]
    fn project_record_missing_primary_degrades_to_event_type_not_raw_json() {
        // An event whose declared projection primary is absent must degrade to
        // its event_type (the honest kind), never a raw-JSON dump of the whole
        // event into the feed.
        let record = json!({ "event_type": "thread_continued", "payload": {} });
        let projection = json!({ "primary": "payload.previous_thread_id", "role": "boundary" });
        let projected = project_record(&record, &projection);
        assert_eq!(projected.primary, "thread_continued");
        assert!(
            !projected.primary.starts_with('{'),
            "never raw JSON: {}",
            projected.primary
        );
    }

    #[test]
    fn project_record_non_event_missing_primary_still_compacts() {
        // A non-event record (rows over a service) has no event_type, so the
        // honest fallback remains the compact record — unchanged behavior.
        let record = json!({ "id": "x", "label": "y" });
        let projection = json!({ "primary": "missing.field" });
        let projected = project_record(&record, &projection);
        assert!(
            projected.primary.starts_with('{'),
            "non-event degrades to compact: {}",
            projected.primary
        );
    }

    #[test]
    fn project_section_list_source_yields_one_row_per_record() {
        let section: SectionBinding = serde_json::from_value(json!({
            "title": "Threads",
            "source_channel": "default",
            "collection": "threads",
            "projection": { "primary": "thread_id", "meta": "status" }
        }))
        .unwrap();
        let response = json!({ "threads": [
            { "thread_id": "T-ab", "status": "running" },
            { "thread_id": "T-cd", "status": "done" }
        ]});
        let rows = project_section(&section, &response);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].primary, "T-ab");
        assert_eq!(rows[0].meta.as_deref(), Some("running"));
        assert_eq!(rows[1].primary, "T-cd");
    }

    #[test]
    fn project_section_detail_source_yields_a_single_row() {
        // No collection → the whole response is one record (e.g. node status).
        let section: SectionBinding = serde_json::from_value(json!({
            "title": "Node",
            "source_channel": "default",
            "projection": { "primary": "version", "meta": "site_id" }
        }))
        .unwrap();
        let response = json!({ "version": "1.0.0", "site_id": "node-xyz", "uptime": 42 });
        let rows = project_section(&section, &response);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].primary, "1.0.0");
        assert_eq!(rows[0].meta.as_deref(), Some("node-xyz"));
    }

    #[test]
    fn project_section_object_collection_is_a_single_detail_row() {
        // A `collection` that resolves to an OBJECT (not an array) is a detail
        // sub-record: the thread-detail lens reads `result` out of the inspect
        // response this way, without dumping the whole payload.
        let section: SectionBinding = serde_json::from_value(json!({
            "title": "Outcome",
            "source_channel": "detail",
            "collection": "result",
            "projection": { "primary": "outcome_code", "meta": "error" }
        }))
        .unwrap();
        let response = json!({
            "thread": { "thread_id": "T-ab" },
            "result": { "outcome_code": "ok", "error": null }
        });
        let rows = project_section(&section, &response);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].primary, "ok");
    }

    #[test]
    fn project_section_null_collection_yields_no_rows_not_a_dump() {
        // `result` is null until a thread finishes. A missing/null collection
        // must degrade to zero rows — NOT to a single row whose primary is the
        // whole compacted response.
        let section: SectionBinding = serde_json::from_value(json!({
            "title": "Outcome",
            "source_channel": "detail",
            "collection": "result",
            "projection": { "primary": "outcome_code", "meta": "error" }
        }))
        .unwrap();
        let response = json!({ "thread": { "thread_id": "T-ab" }, "result": null });
        assert!(project_section(&section, &response).is_empty());
        // Absent entirely, too.
        let bare = json!({ "thread": { "thread_id": "T-ab" } });
        assert!(project_section(&section, &bare).is_empty());
    }

    #[test]
    fn sourceless_view_with_empty_sources_map_parses() {
        let views = json!({
            "view:ryeos/input": {
                "widget": "text",
                "sources": {},
                "projections": {},
                "refresh": {},
                "input": { "id": "line", "submit": "route" }
            }
        });
        let surface = json!({ "views": views });
        let out = views_from_surface(Some(&surface));
        let binding = out
            .get("view:ryeos/input")
            .expect("sourceless view must produce a binding, not be dropped");
        assert!(
            binding.sources.is_empty(),
            "empty sources map is sourceless"
        );
        assert!(
            binding.degraded.is_none(),
            "a sourceless view is not an error"
        );
        assert!(binding.input.is_some());
    }

    #[test]
    fn unparseable_binding_degrades_visibly_not_silently() {
        // A binding that cannot parse becomes a degraded placeholder
        // carrying the reason — never a silent disappearance that the
        // renderer reports as "not embedded".
        let surface = json!({ "views": {
            "view:ryeos/broken": { "widget": 12345 }  // widget must be a string
        }});
        let out = views_from_surface(Some(&surface));
        let binding = out
            .get("view:ryeos/broken")
            .expect("a failed binding must still be present, degraded");
        assert!(
            binding
                .degraded
                .as_deref()
                .is_some_and(|m| m.contains("invalid view binding")),
            "degraded binding carries the parse reason"
        );
    }

    #[test]
    fn daemon_embedded_degraded_entry_carries_reason() {
        // A view the daemon could not resolve server-side arrives as
        // `{"degraded": <reason>}` in the embedded views map. It must
        // become a placeholder binding carrying that reason verbatim —
        // the same degrade path as a client-side parse failure.
        let surface = json!({ "views": {
            "view:ryeos/gone": { "degraded": "item not found" }
        }});
        let out = views_from_surface(Some(&surface));
        let binding = out.get("view:ryeos/gone").expect("present");
        assert_eq!(binding.degraded.as_deref(), Some("item not found"));
        assert_eq!(binding.view_ref.as_deref(), Some("view:ryeos/gone"));
    }

    #[test]
    fn embedded_view_authorship_parses() {
        let surface = json!({ "views": {
            "view:proj/mine": {
                "widget": "rows",
                "authorship": { "space": "project", "trust_class": "untrusted_project" }
            }
        }});
        let out = views_from_surface(Some(&surface));
        let binding = out.get("view:proj/mine").expect("present");
        assert!(binding.degraded.is_none(), "{:?}", binding.degraded);
        let authorship = binding.authorship.as_ref().expect("authorship parsed");
        assert_eq!(authorship.space, "project");
        assert_eq!(authorship.trust_class, "untrusted_project");
        assert_eq!(authorship.item_ref, None);
        assert_eq!(authorship.signer, None);
        assert!(authorship.source_refs.is_empty());
        assert_eq!(authorship.mark_tail(), "untrusted");
    }

    #[test]
    fn an_untrusted_signer_never_hides_the_trust_word() {
        let authorship = |trust_class: &str| ItemAuthorship {
            space: "project".into(),
            trust_class: trust_class.into(),
            item_ref: None,
            signer: Some(ItemSigner {
                fingerprint: "0123456789abcdef".into(),
                name: Some("leo".into()),
            }),
            source_refs: Vec::new(),
        };
        assert_eq!(authorship("trusted_project").mark_tail(), "leo");
        assert_eq!(
            authorship("untrusted_project").mark_tail(),
            "untrusted \u{b7} leo"
        );
        assert_eq!(authorship("unsigned").mark_tail(), "unsigned \u{b7} leo");
    }

    #[test]
    fn embedded_view_authorship_full_shape_parses() {
        let surface = json!({ "views": {
            "view:farm/project/field": {
                "widget": "rows",
                "authorship": {
                    "space": "project",
                    "trust_class": "trusted_project",
                    "ref": "view:farm/project/field",
                    "signer": { "fingerprint": "0123456789abcdef", "name": "leo" },
                    "source_refs": ["service:ui/ryeos-ui/field/project"]
                }
            },
            "view:farm/project/nameless": {
                "widget": "rows",
                "authorship": {
                    "space": "project",
                    "trust_class": "trusted_project",
                    "signer": { "fingerprint": "0123456789abcdef" }
                }
            }
        }});
        let out = views_from_surface(Some(&surface));
        let full = out.get("view:farm/project/field").expect("present");
        assert!(full.degraded.is_none(), "{:?}", full.degraded);
        let authorship = full.authorship.as_ref().expect("authorship parsed");
        assert_eq!(
            authorship.item_ref.as_deref(),
            Some("view:farm/project/field")
        );
        assert_eq!(
            authorship.source_refs,
            vec!["service:ui/ryeos-ui/field/project"]
        );
        let signer = authorship.signer.as_ref().expect("signer parsed");
        assert_eq!(signer.fingerprint, "0123456789abcdef");
        assert_eq!(signer.name.as_deref(), Some("leo"));
        assert_eq!(authorship.mark_tail(), "leo");
        let nameless = out.get("view:farm/project/nameless").expect("present");
        let authorship = nameless.authorship.as_ref().expect("authorship parsed");
        assert_eq!(authorship.mark_tail(), "01234567");
    }

    #[test]
    fn embedded_bundle_view_has_no_authorship() {
        let surface = json!({ "views": {
            "view:ryeos/threads": { "widget": "rows" }
        }});
        let out = views_from_surface(Some(&surface));
        let binding = out.get("view:ryeos/threads").expect("present");
        assert!(binding.degraded.is_none(), "{:?}", binding.degraded);
        assert_eq!(binding.authorship, None);
    }

    #[test]
    fn a_view_with_a_refused_source_declaration_degrades_alone() {
        let surface = json!({ "views": {
            "view:test/good": { "widget": "rows", "sources": {"default": {
                "ref": "service:test/rows", "collection": "rows"}}},
            "view:test/key-named-value": { "widget": "rows", "sources": {"default": {
                "ref": "service:test/rows",
                "collection": {"path": "items", "entries": "map", "key_as": "value"}}}},
            "view:test/bad-contract": { "widget": "rows", "sources": {"default": {
                "ref": "service:test/rows", "contract": "node.journal"}}}
        }});
        let out = views_from_surface(Some(&surface));
        assert!(out["view:test/good"].degraded.is_none());
        for refused in ["view:test/key-named-value", "view:test/bad-contract"] {
            let reason = out[refused].degraded.as_deref().expect("degraded");
            assert!(
                reason.starts_with("invalid view binding"),
                "{refused}: {reason}"
            );
        }
    }

    #[test]
    fn degraded_entry_has_no_authorship() {
        let surface = json!({ "views": {
            "view:ryeos/gone": { "degraded": "item not found" }
        }});
        let out = views_from_surface(Some(&surface));
        let binding = out.get("view:ryeos/gone").expect("present");
        assert_eq!(binding.degraded.as_deref(), Some("item not found"));
        assert_eq!(binding.authorship, None);
    }

    #[test]
    fn valid_input_target_parses() {
        let surface = json!({ "views": {
            "view:ryeos/ok": { "widget": "text",
                "input": { "id": "p", "submit": "route", "target": { "cycle": "route_chains" } } }
        }});
        let b = views_from_surface(Some(&surface));
        let b = b.get("view:ryeos/ok").expect("present");
        assert!(
            b.degraded.is_none(),
            "valid target parses: {:?}",
            b.degraded
        );
        assert_eq!(
            b.input.as_ref().unwrap().target.as_ref().unwrap().cycle,
            InputTargetCycle::RouteChains
        );
    }

    #[test]
    fn target_on_non_route_input_degrades() {
        let surface = json!({ "views": {
            "view:ryeos/bad": { "widget": "text",
                "input": { "id": "p", "submit": "open_thing", "target": { "cycle": "route_chains" } } }
        }});
        let b = views_from_surface(Some(&surface));
        let b = b.get("view:ryeos/bad").expect("present");
        assert!(
            b.degraded
                .as_deref()
                .is_some_and(|m| m.contains("target") && m.contains("route")),
            "target without submit:route degrades visibly: {:?}",
            b.degraded
        );
    }

    #[test]
    fn unknown_target_cycle_vocabulary_degrades() {
        let surface = json!({ "views": {
            "view:ryeos/badcycle": { "widget": "text",
                "input": { "id": "p", "submit": "route", "target": { "cycle": "galaxies" } } }
        }});
        let b = views_from_surface(Some(&surface));
        let b = b.get("view:ryeos/badcycle").expect("present");
        assert!(
            b.degraded
                .as_deref()
                .is_some_and(|m| m.contains("invalid view binding")),
            "unknown cycle vocabulary degrades, not silently ignored: {:?}",
            b.degraded
        );
    }

    #[test]
    fn unknown_refresh_key_degrades() {
        // A typo'd refresh rule (e.g. `on_face`) would silently never refresh;
        // it must degrade visibly like any other binding mistake.
        let surface = json!({ "views": {
            "view:ryeos/badrefresh": { "widget": "text", "refresh": { "on_face": "selection" } }
        }});
        let b = views_from_surface(Some(&surface));
        let b = b.get("view:ryeos/badrefresh").expect("present");
        assert!(
            b.degraded
                .as_deref()
                .is_some_and(|m| m.contains("invalid view binding") && m.contains("on_face")),
            "a typo'd refresh key degrades visibly, not silently: {:?}",
            b.degraded
        );
    }

    #[test]
    fn malformed_refresh_shapes_and_values_degrade_visibly() {
        for (refresh, expected) in [
            (json!("thread"), "expected a mapping"),
            (json!({"on_facet": []}), "refresh.on_facet"),
            (json!({"on_hint": []}), "refresh.on_hint"),
            (json!({"on_hint": ["thread", 7]}), "refresh.on_hint"),
        ] {
            let surface = json!({
                "views": {
                    "view:ryeos/bad-refresh": {
                        "widget": "text",
                        "refresh": refresh
                    }
                }
            });
            let binding = views_from_surface(Some(&surface))
                .remove("view:ryeos/bad-refresh")
                .unwrap();
            assert!(
                binding
                    .degraded
                    .as_deref()
                    .is_some_and(|reason| reason.contains(expected)),
                "malformed refresh must degrade visibly: {:?}",
                binding.degraded
            );
        }

        let source_surface = json!({
            "views": {
                "view:ryeos/bad-source-refresh": {
                    "widget": "text",
                    "sources": {
                        "default": {"ref": "service:test", "refresh": true}
                    }
                }
            }
        });
        let binding = views_from_surface(Some(&source_surface))
            .remove("view:ryeos/bad-source-refresh")
            .unwrap();
        assert!(binding.degraded.as_deref().is_some_and(|reason| {
            reason.contains("source 'default'") && reason.contains("expected a mapping")
        }));
    }

    #[test]
    fn known_refresh_keys_parse() {
        let surface = json!({ "views": {
            "view:ryeos/okrefresh": { "widget": "text",
                "refresh": { "on_facet": "selection", "on_hint": "thread" } },
            "view:ryeos/okrefresh-list": { "widget": "text",
                "refresh": { "on_hint": ["thread", "activity"] } }
        }});
        let bindings = views_from_surface(Some(&surface));
        let b = bindings.get("view:ryeos/okrefresh").expect("present");
        assert!(
            b.degraded.is_none(),
            "known refresh keys parse cleanly: {:?}",
            b.degraded
        );
        let b = bindings.get("view:ryeos/okrefresh-list").expect("present");
        assert!(
            b.degraded.is_none(),
            "list-form on_hint parses cleanly: {:?}",
            b.degraded
        );
    }

    #[test]
    fn named_source_refresh_override_parses_and_validates() {
        let surface = json!({
            "views": {
                "view:test/field": {
                    "widget": "field",
                    "sources": {
                        "execution": {
                            "ref": "service:test/execution",
                            "refresh": {"on_hint": ["thread", "activity"]}
                        }
                    },
                    "projections": {"schema_version": "ryeos.ui.field.projection.v1"}
                }
            }
        });
        let views = views_from_surface(Some(&surface));
        let binding = &views["view:test/field"];
        assert!(binding.degraded.is_none());
        assert_eq!(
            binding.sources["execution"].refresh,
            json!({"on_hint": ["thread", "activity"]})
        );
    }

    #[test]
    fn field_without_a_named_source_degrades_at_binding_time() {
        let surface = json!({
            "views": {
                "view:test/field": {
                    "widget": "field",
                    "sources": {},
                    "projections": {"schema_version": "ryeos.ui.field.projection.v1"}
                }
            }
        });
        let views = views_from_surface(Some(&surface));
        assert!(
            views["view:test/field"]
                .degraded
                .as_deref()
                .is_some_and(|reason| reason.contains("at least one named source"))
        );
    }

    #[test]
    fn expand_fields_parse_from_projection_content() {
        let binding: ViewBinding = serde_json::from_value(json!({
            "widget": "table",
            "projections": {
                "columns": [{ "label": "thread", "field": "thread_id" }],
                "expand": { "fields": ["thread_id", "chain_root_id"] }
            }
        }))
        .unwrap();
        assert_eq!(
            expand_fields(&binding),
            vec!["thread_id".to_string(), "chain_root_id".to_string()]
        );
    }

    #[test]
    fn target_physical_keys_field_degrades() {
        // Physical keys do not belong in content — deny_unknown_fields.
        let surface = json!({ "views": {
            "view:ryeos/keys": { "widget": "text",
                "input": { "id": "p", "submit": "route",
                    "target": { "cycle": "route_chains", "keys": { "next": "Tab" } } } }
        }});
        let b = views_from_surface(Some(&surface));
        let b = b.get("view:ryeos/keys").expect("present");
        assert!(
            b.degraded.is_some(),
            "keys: under target degrades, not dropped"
        );
    }

    #[test]
    fn target_include_new_field_degrades() {
        // include_new is not author-controlled — deny_unknown_fields.
        let surface = json!({ "views": {
            "view:ryeos/incnew": { "widget": "text",
                "input": { "id": "p", "submit": "route",
                    "target": { "cycle": "route_chains", "include_new": true } } }
        }});
        let b = views_from_surface(Some(&surface));
        let b = b.get("view:ryeos/incnew").expect("present");
        assert!(
            b.degraded.is_some(),
            "include_new: under target degrades, not dropped"
        );
    }

    #[test]
    fn rows_project_with_tone_map() {
        let response = json!({ "schema": "ryeos.read.threads.list/v1", "coverage": { "state": "observed", "reason": "projection_locator_not_exhaustive" }, "rows": [
            { "item_ref": "directive:x", "status": "failed", "thread_id": "T-1" },
            { "item_ref": "service:y", "status": "running", "thread_id": "T-2" }
        ]});
        let rows = project_records(&threads_binding(), &response);
        assert_eq!(rows[0].primary, "directive:x");
        assert_eq!(rows[0].tone.as_deref(), Some("danger"));
        assert_eq!(rows[1].tone.as_deref(), Some("neutral"));
        assert_eq!(rows[1].meta.as_deref(), Some("running"));
    }

    #[test]
    fn detail_projects_and_degrades() {
        let binding: ViewBinding = serde_json::from_value(json!({
            "widget": "key_value",
            "projections": { "detail": ["canonical_ref", "kind", "missing.field"] }
        }))
        .unwrap();
        let response = json!({ "canonical_ref": "view:x", "kind": "view" });
        let detail = project_detail(&binding, &response);
        assert_eq!(detail.len(), 2);
        assert_eq!(
            detail[0],
            ("canonical_ref".to_string(), "view:x".to_string())
        );
    }

    #[test]
    fn authored_item_inspector_projects_nested_response_and_inline_summary() {
        let path = ryeos_engine::test_support::workspace_root()
            .join("bundles/ryeos-ui/.ryeos/views/ryeos/item/inspector.yaml");
        let authored: Value =
            serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let binding: ViewBinding = serde_json::from_value(json!({
            "widget": authored["widget"],
            "projections": authored["projections"]
        }))
        .unwrap();
        let response = json!({
            "schema_version": "ryeos-ui.item.inspect.v1",
            "item": {
                "canonical_ref": "tool:example/check",
                "item_kind": "tool",
                "space": "bundle",
                "executable": true,
                "trust": {"class": "trusted"}
            },
            "effective": {"description": "Check input"},
            "effective_coverage": {"state": "available", "reason": "read_succeeded"},
            "raw_coverage": {"state": "not_requested", "reason": "not_requested"}
        });
        let detail = project_detail(&binding, &response);
        assert!(detail.contains(&("item.canonical_ref".into(), "tool:example/check".into())));
        assert!(detail.contains(&("item.item_kind".into(), "tool".into())));
        assert!(detail.iter().any(|(key, _)| key == "effective"));
        assert!(detail.contains(&("effective_coverage.state".into(), "available".into())));
        assert!(detail.contains(&("raw_coverage.state".into(), "not_requested".into())));
        let failed = project_detail(
            &binding,
            &json!({
                "effective_coverage": {"state": "failed", "reason": "read_failed"}
            }),
        );
        assert!(failed.contains(&("effective_coverage.state".into(), "failed".into())));
        assert!(failed.contains(&("effective_coverage.reason".into(), "read_failed".into())));
        let summary = project_detail(
            &binding,
            &json!({"title": "Failure", "detail": "Exact cause"}),
        );
        assert_eq!(
            summary,
            vec![
                ("title".into(), "Failure".into()),
                ("detail".into(), "Exact cause".into())
            ]
        );
    }

    #[test]
    fn authored_catalogue_inspection_preserves_attachment_project_scope() {
        let root = ryeos_engine::test_support::workspace_root()
            .join("bundles/ryeos-ui/.ryeos/views/ryeos");
        let read = |relative: &str| -> Value {
            serde_yaml::from_str(&std::fs::read_to_string(root.join(relative)).unwrap()).unwrap()
        };
        let inspector = read("item/inspector.yaml");
        for relative in ["items/space.yaml", "item/inspector.yaml"] {
            let view = read(relative);
            let source: SourceBinding =
                serde_json::from_value(view["sources"]["default"].clone()).unwrap();
            assert!(!source.requires_project, "{relative}");
            assert!(source.params.get("project_path").is_none(), "{relative}");
        }
        let project = read("project/items.yaml");
        assert_eq!(project["sources"]["default"]["requires_project"], true);
        for relative in ["items/space.yaml", "project/items.yaml"] {
            let view = read(relative);
            let action = view["affordances"]
                .as_array()
                .unwrap()
                .iter()
                .find(|action| action["id"] == "inspect")
                .unwrap();
            assert_eq!(action["invoke"]["plane"], "ui");
            assert_eq!(action["invoke"]["facet"], "selection");
            assert_eq!(
                action["invoke"]["value"],
                json!({"item": "{record.canonical_ref}"})
            );
            assert_eq!(action["invoke"]["open_view"], "view:ryeos/item/inspector");
            assert_eq!(action["invoke"]["drill"], true);
            let resolved = resolve_params(&inspector["sources"]["default"]["params"], |key| {
                (key == "selection").then(|| json!({"item": "tool:example/check"}))
            });
            assert_eq!(resolved["canonical_ref"], "tool:example/check");
            assert!(resolved.get("project_path").is_none());
        }
    }

    #[test]
    fn authored_node_inspection_has_no_conversation_route_and_declares_exact_view_targets() {
        fn refs(value: &Value, queue: &mut Vec<String>) {
            match value {
                Value::String(value)
                    if value.starts_with("view:") || value.starts_with("view_set:") =>
                {
                    queue.push(value.clone())
                }
                Value::Array(values) => values.iter().for_each(|value| refs(value, queue)),
                Value::Object(values) => values.values().for_each(|value| refs(value, queue)),
                _ => {}
            }
        }
        let root = ryeos_engine::test_support::workspace_root().join("bundles/ryeos-ui/.ryeos");
        let node: Value = serde_yaml::from_str(
            &std::fs::read_to_string(root.join("surfaces/ryeos/ui/node.yaml")).unwrap(),
        )
        .unwrap();
        assert!(node.get("input").is_none());
        assert!(node.get("affordances").is_none());
        // The Node Surface opens as tabs: its overview (the former tiles), then
        // Workers and Secrets.
        assert_eq!(node["tiles"], json!([]));
        assert_eq!(
            node["view_sets"],
            json!([
                "view_set:ryeos/ui/node-overview",
                "view_set:ryeos/ui/node-workers",
                "view_set:ryeos/ui/node-secrets"
            ])
        );
        let mut queue = Vec::new();
        refs(&node, &mut queue);
        let mut visited = std::collections::BTreeSet::new();
        let mut sources = std::collections::BTreeSet::new();
        let mut actions = std::collections::BTreeSet::new();
        while let Some(view_ref) = queue.pop() {
            if !visited.insert(view_ref.clone()) {
                continue;
            }
            // A view set's views are part of the Surface's closure.
            if let Some(set) = view_ref.strip_prefix("view_set:") {
                let set: Value = serde_yaml::from_str(
                    &std::fs::read_to_string(root.join("view_sets").join(format!("{set}.yaml")))
                        .unwrap(),
                )
                .unwrap();
                refs(&set["root"], &mut queue);
                continue;
            }
            let path = root
                .join("views")
                .join(format!("{}.yaml", view_ref.strip_prefix("view:").unwrap()));
            let view: Value =
                serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            refs(&view, &mut queue);
            for source in view
                .get("sources")
                .and_then(Value::as_object)
                .into_iter()
                .flat_map(|map| map.values())
            {
                let target = source["ref"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("service:")
                    .unwrap();
                sources.insert(format!("ryeos.execute.service.{target}"));
            }
            for action in view
                .get("affordances")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if action["invoke"]["plane"] == "rye" {
                    let target = action["invoke"]["ref"]
                        .as_str()
                        .unwrap()
                        .strip_prefix("service:")
                        .unwrap();
                    // The Node Surface may decline an ask, never approve one:
                    // every answer it can send is the literal false.
                    if target == "worker-executions/resolve-approval" {
                        assert_eq!(
                            action["invoke"]["args"]["accept"],
                            json!(false),
                            "{view_ref}: a Node Surface answer is the literal false"
                        );
                    }
                    actions.insert(format!("ryeos.execute.service.{target}"));
                }
            }
        }
        // A lane must name the capabilities a listed service itself requires. The machines
        // view reads a UI service that fans out through the node's locality service, so the
        // lane carries that capability although no view names the service directly.
        sources.insert("ryeos.execute.service.node/locality/groups".to_owned());
        // projects/add declares the live-write capability in its signed
        // required_caps, so a lane that binds it lists that capability too.
        if actions.contains("ryeos.execute.service.projects/add") {
            actions.insert("ryeos.write.project.live".to_owned());
        }
        for (lane, expected) in [("sources", sources), ("affordances", actions)] {
            let declared: std::collections::BTreeSet<String> = node["capabilities"][lane]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_owned())
                .collect();
            assert_eq!(declared, expected, "{lane}");
            assert!(declared.iter().all(|capability| !capability.contains('*')));
        }
        let gc: Value = serde_yaml::from_str(
            &std::fs::read_to_string(root.join("views/ryeos/node/gc.yaml")).unwrap(),
        )
        .unwrap();
        let source: SourceBinding =
            serde_json::from_value(gc["sources"]["default"].clone()).unwrap();
        assert!(!source.requires_project);
        assert_eq!(source.params, json!({}));
        assert_eq!(source.item_ref, "service:ui/ryeos-ui/gc/status");
        let service: Value = serde_yaml::from_str(
            &std::fs::read_to_string(root.join("services/ui/ryeos-ui/gc/status.yaml")).unwrap(),
        )
        .unwrap();
        assert_eq!(service["ui_read_only"], true);
        assert_eq!(service["state_access"], "read_only_existing");
    }

    #[test]
    fn authored_remotes_show_invalid_entries_without_network_probe() {
        let path = ryeos_engine::test_support::workspace_root()
            .join("bundles/ryeos-ui/.ryeos/views/ryeos/node/remotes.yaml");
        let view: Value = serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(view["widget"], "sections");
        assert_eq!(view["sources"].as_object().unwrap().len(), 1);
        assert_eq!(
            view["sources"]["default"]["ref"],
            "service:ui/ryeos-ui/remotes/list"
        );
        assert!(view.get("affordances").is_none());
        let sections: Vec<SectionBinding> =
            serde_json::from_value(view["sections"].clone()).unwrap();
        assert!(sections.iter().any(|section| {
            section
                .collection
                .as_ref()
                .and_then(CollectionBinding::as_plain)
                == Some("remotes")
                && section.title.contains("not probed")
        }));
        let invalid = json!({"name": "broken", "error": "invalid configuration", "repair_hint": "repair this entry"});
        let invalid_sections: Vec<_> = sections
            .iter()
            .filter(|section| {
                section
                    .collection
                    .as_ref()
                    .and_then(CollectionBinding::as_plain)
                    == Some("invalid_remotes")
            })
            .collect();
        assert_eq!(invalid_sections.len(), 2);
        let projected: Vec<_> = invalid_sections
            .iter()
            .map(|section| project_record(&invalid, &section.projection))
            .collect();
        assert!(projected.iter().all(|row| row.primary == "broken"));
        assert!(
            projected
                .iter()
                .any(|row| row.meta.as_deref() == Some("invalid configuration"))
        );
        assert!(
            projected
                .iter()
                .any(|row| row.meta.as_deref() == Some("repair this entry"))
        );
        assert!(sections.iter().all(|section| section.activate.is_none()));
        let configured = sections
            .iter()
            .find(|section| {
                section
                    .collection
                    .as_ref()
                    .and_then(CollectionBinding::as_plain)
                    == Some("remotes")
            })
            .unwrap();
        let fields = expand_fields_from_projection(&configured.projection);
        for field in [
            "scope",
            "principal_id",
            "site_id",
            "config_path",
            "project_bindings",
        ] {
            assert!(fields.iter().any(|candidate| candidate == field));
        }
        let remote = json!({"name":"build", "scope":"project", "principal_id":"principal", "site_id":"site", "config_path":"config/remote.yaml", "project_bindings":[]});
        assert_eq!(field_text(&remote, "scope").as_deref(), Some("project"));
        assert!(invalid_sections.iter().any(|section| {
            expand_fields_from_projection(&section.projection)
                .iter()
                .any(|field| field == "repair_hint")
        }));
        assert!(
            sections
                .iter()
                .all(|section| section.projection["identity"] == "name")
        );
    }

    #[test]
    fn thread_detail_label_value_sections_lead_with_the_label() {
        let path = ryeos_engine::test_support::workspace_root()
            .join("bundles/ryeos-ui/.ryeos/views/ryeos/threads/detail.yaml");
        let binding: ViewBinding =
            serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let response = json!({
            "execution_meta": [{"label": "executor", "value": "directive-runtime"}],
            "usage": [{"label": "tokens in", "value": "184,220"}],
        });
        for (title, label, value) in [
            ("Execution", "executor", "directive-runtime"),
            ("Usage", "tokens in", "184,220"),
        ] {
            let section = binding
                .sections
                .iter()
                .find(|section| section.title == title)
                .expect("section is authored");
            let rows = project_section(section, &response);
            assert_eq!(rows.len(), 1, "{title}");
            assert_eq!(rows[0].primary, label, "{title}: the name leads");
            assert_eq!(rows[0].meta.as_deref(), Some(value), "{title}");
        }
    }

    #[test]
    fn authored_outcome_coverage_remains_visible_without_a_result() {
        let root = ryeos_engine::test_support::workspace_root()
            .join("bundles/ryeos-ui/.ryeos/views/ryeos");
        for relative in ["work/evidence.yaml", "threads/detail.yaml"] {
            let authored: Value =
                serde_yaml::from_str(&std::fs::read_to_string(root.join(relative)).unwrap())
                    .unwrap();
            let sections: Vec<SectionBinding> =
                serde_json::from_value(authored["sections"].clone()).unwrap();
            let section = sections
                .iter()
                .find(|section| {
                    section
                        .collection
                        .as_ref()
                        .and_then(CollectionBinding::as_plain)
                        == Some("outcome_coverage")
                })
                .unwrap();
            assert!(section.activate.is_none());
            for (state, reason, status) in [
                (
                    "pending",
                    "nonterminal_snapshot_has_no_outcome_fields_yet",
                    "running",
                ),
                (
                    "absent",
                    "terminal_snapshot_declares_no_outcome_fields",
                    "completed",
                ),
                ("available", "signed_outcome_fields_retained", "failed"),
            ] {
                let rows = project_section(
                    section,
                    &json!({"result":null,
                    "outcome_coverage":{"state":state,"reason":reason,"thread_status":status}}),
                );
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].primary, state);
                assert_eq!(rows[0].meta.as_deref(), Some(reason));
                assert_eq!(
                    field_text(&rows[0].raw, "thread_status").as_deref(),
                    Some(status)
                );
                assert!(
                    expand_fields_from_projection(&section.projection)
                        .contains(&"thread_status".to_string())
                );
            }
        }
    }

    #[test]
    fn authored_artifact_sections_show_signed_identity_and_metadata_without_blob_actions() {
        let root = ryeos_engine::test_support::workspace_root()
            .join("bundles/ryeos-ui/.ryeos/views/ryeos");
        for relative in ["work/evidence.yaml", "threads/detail.yaml"] {
            let authored: Value =
                serde_yaml::from_str(&std::fs::read_to_string(root.join(relative)).unwrap())
                    .unwrap();
            let sections: Vec<SectionBinding> =
                serde_json::from_value(authored["sections"].clone()).unwrap();
            let section = sections
                .iter()
                .find(|section| {
                    section
                        .collection
                        .as_ref()
                        .and_then(CollectionBinding::as_plain)
                        == Some("artifacts")
                })
                .unwrap();
            assert!(section.activate.is_none());
            assert_eq!(section.projection["identity"], "artifact_id");
            let artifact = json!({
                "artifact_id":42, "artifact_type":"diagnostic_report", "uri":"", "content_hash":null,
                "metadata":{"outcome":"passed", "checks":3}
            });
            let rows = project_section(section, &json!({"artifacts":[artifact.clone()]}));
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].primary, "diagnostic_report");
            assert_eq!(rows[0].meta.as_deref(), Some("42"));
            let fields = expand_fields_from_projection(&section.projection);
            assert_eq!(fields, vec!["artifact_id", "artifact_type", "metadata"]);
            assert_eq!(
                serde_json::from_str::<Value>(&field_text(&artifact, &fields[2]).unwrap()).unwrap(),
                artifact["metadata"]
            );
            assert!(
                !fields
                    .iter()
                    .any(|field| field == "uri" || field == "content_hash")
            );
        }
    }

    #[test]
    fn authored_schedule_lists_do_not_activate_mutations_on_selection() {
        for relative in ["schedules/list.yaml", "project/schedules.yaml"] {
            let path = ryeos_engine::test_support::workspace_root()
                .join("bundles/ryeos-ui/.ryeos/views/ryeos")
                .join(relative);
            let authored: Value =
                serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            assert!(authored.get("selection").is_none(), "{relative}");
            let actions = authored["affordances"].as_array().unwrap();
            assert!(actions.iter().any(|action| action["id"] == "pause"));
            assert!(actions.iter().any(|action| action["id"] == "resume"));
        }
    }

    #[test]
    fn authored_execution_inspection_uses_selection_without_conversation_routing() {
        let root = ryeos_engine::test_support::workspace_root()
            .join("bundles/ryeos-ui/.ryeos/views/ryeos");
        let read = |relative: &str| -> Value {
            serde_yaml::from_str(&std::fs::read_to_string(root.join(relative)).unwrap()).unwrap()
        };
        for (relative, id, destination) in [
            ("node/threads/history.yaml", "watch", "threads/detail"),
            ("node/threads/history.yaml", "tree", "thread/tree"),
            ("node/events.yaml", "watch-thread", "threads/detail"),
            ("home/overview.yaml", "watch-thread", "threads/detail"),
            ("thread/tree.yaml", "watch", "threads/detail"),
            ("threads/list.yaml", "tree", "thread/tree"),
            ("threads/history.yaml", "tree", "thread/tree"),
        ] {
            let view = read(relative);
            let action = view["affordances"]
                .as_array()
                .unwrap()
                .iter()
                .find(|action| action["id"] == id)
                .unwrap();
            assert_eq!(action["invoke"]["plane"], "ui", "{relative}:{id}");
            assert_eq!(action["invoke"]["facet"], "selection", "{relative}:{id}");
            assert_eq!(
                action["invoke"]["value"],
                json!({"thread_id": "{record.thread_id}"})
            );
            assert_eq!(
                action["invoke"]["open_view"],
                format!("view:ryeos/{destination}")
            );
            assert_eq!(action["invoke"]["drill"], true);
            let target = read(&format!("{destination}.yaml"));
            for source in target["sources"].as_object().unwrap().values() {
                assert_eq!(source["params"]["thread_id"], "@facet:selection.thread_id");
                let resolved = resolve_params(&source["params"], |key| {
                    (key == "selection").then(|| json!({"thread_id": "T-inspected"}))
                });
                assert_eq!(resolved["thread_id"], "T-inspected");
                let unresolved = resolve_params(&source["params"], |key| {
                    (key == "input.route").then(|| json!({"thread": "T-conversation"}))
                });
                assert!(unresolved["thread_id"].is_null());
            }
        }
        // Generic execution lists inspect executions, not conversation routes.
        for relative in ["threads/list.yaml", "threads/history.yaml"] {
            let view = read(relative);
            let watch = view["affordances"]
                .as_array()
                .unwrap()
                .iter()
                .find(|action| action["id"] == "watch")
                .unwrap();
            assert_eq!(watch["invoke"]["facet"], "selection");
            assert_eq!(
                watch["invoke"]["value"],
                json!({"thread_id":"{record.thread_id}"})
            );
            assert_eq!(watch["invoke"]["open_view"], "view:ryeos/threads/detail");
        }
        assert_eq!(
            read("thread/transcript.yaml")["sources"]["default"]["params"]["chain_root_id"],
            "@facet:input.route.chain_root"
        );
        assert_eq!(
            read("thread/conversation.yaml")["extends"],
            "view:ryeos/thread/transcript"
        );
    }

    #[test]
    fn facet_params_resolve_explicitly() {
        let params = json!({ "chain_root_id": "@facet:input.route.thread", "limit": 5 });
        let resolved = resolve_params(&params, |key| {
            (key == "input.route").then(|| json!({ "thread": "T-9" }))
        });
        assert_eq!(resolved["chain_root_id"], "T-9");
        assert_eq!(resolved["limit"], 5);
    }

    #[test]
    fn defaulting_facet_param_resolves_and_falls_back() {
        // `@facet:x|default` resolves to the facet when present…
        let present = resolve_params(
            &json!({ "status": "@facet:threads.filter.status|" }),
            |key| (key == "threads.filter").then(|| json!({ "status": "running" })),
        );
        assert_eq!(present["status"], "running");

        // …and to the literal default when the facet is absent, so an unset
        // optional filter never resolves to null (which would suppress the
        // list fetch). Empty default → "" (a service reads it as "no filter").
        let absent = resolve_params(
            &json!({ "status": "@facet:threads.filter.status|", "kind": "@facet:threads.filter.kind|all" }),
            |_| None,
        );
        assert_eq!(absent["status"], "");
        assert_eq!(absent["kind"], "all");

        // A bare (non-defaulting) reference still resolves to null when unset —
        // required params (e.g. inspect thread_id) keep suppressing the fetch.
        let required = resolve_params(
            &json!({ "thread_id": "@facet:selection.thread_id" }),
            |_| None,
        );
        assert!(required["thread_id"].is_null());
    }

    #[test]
    fn missing_projection_degrades_to_raw() {
        let binding: ViewBinding = serde_json::from_value(json!({
            "widget": "rows",
            "sources": { "default": { "ref": "service:x", "collection": "items" } },
            "projections": {}
        }))
        .unwrap();
        let response = json!({ "items": [ { "a": 1 } ] });
        let rows = project_records(&binding, &response);
        assert!(rows[0].primary.contains("\"a\""));
        assert_eq!(rows[0].raw, json!({ "a": 1 }));
    }

    #[test]
    fn feeds_fields_declare_a_cyclable_live_filter() {
        let b: ViewBinding = serde_json::from_value(json!({
            "widget": "table",
            "sources": { "default": { "ref": "service:x", "params": {}, "collection": "rows" } },
            "input": { "id": "filter", "feeds": { "fields": [
                { "param": "status", "label": "status" },
                { "param": "requested_by", "label": "source" }
            ] } }
        }))
        .unwrap();
        let input = b.input.as_ref().unwrap();
        let feeds = input.feeds.as_ref().unwrap();
        assert_eq!(feeds.field_count(), 2);
        assert_eq!(feeds.active_param(0), "status");
        assert_eq!(feeds.active_param(1), "requested_by");
        // The index wraps, so a caller never has to clamp.
        assert_eq!(feeds.active_param(2), "status");
        assert_eq!(feeds.active_label(1), Some("source"));
        // No submit → still a live filter, just multi-field.
        assert!(input.is_live_filter());

        // Single-field feeds keep working (param, no fields).
        let single: ViewBinding = serde_json::from_value(json!({
            "widget": "table",
            "sources": { "default": { "ref": "service:x", "params": {}, "collection": "rows" } },
            "input": { "id": "filter", "feeds": { "param": "status" } }
        }))
        .unwrap();
        let feeds = single.input.as_ref().unwrap().feeds.as_ref().unwrap();
        assert_eq!(feeds.field_count(), 0);
        assert_eq!(feeds.active_param(0), "status");
    }

    #[test]
    fn parses_singular_input_block_with_three_submit_modes() {
        let feeds: ViewBinding = serde_json::from_value(json!({
            "widget": "rows",
            "sources": { "default": { "ref": "service:x", "params": {}, "collection": "items" } },
            "input": { "id": "filter", "placeholder": "filter…", "feeds": { "param": "query", "debounce_ms": 120 } }
        }))
        .unwrap();
        let input = feeds.input.as_ref().unwrap();
        assert_eq!(input.id, "filter");
        assert_eq!(input.feeds.as_ref().unwrap().param, "query");
        assert_eq!(input.feeds.as_ref().unwrap().debounce_ms, Some(120));
        assert!(input.submit_affordance().is_none());
        assert!(!input.submits_to_route());

        let affordance: ViewBinding = serde_json::from_value(json!({
            "widget": "text",
            "input": { "id": "line", "submit": "run" }
        }))
        .unwrap();
        assert_eq!(affordance.input.unwrap().submit_affordance(), Some("run"));

        let route: ViewBinding = serde_json::from_value(json!({
            "widget": "text",
            "input": { "id": "line", "submit": "route",
                       "completion": { "ref": "service:commands/list", "collection": "commands" } }
        }))
        .unwrap();
        let route_input = route.input.unwrap();
        assert!(route_input.submits_to_route());
        assert!(route_input.submit_affordance().is_none());
        assert_eq!(
            route_input.completion.unwrap().item_ref,
            "service:commands/list"
        );
    }

    #[test]
    fn inputs_plural_list_form_is_rejected() {
        // Input is singular: there is no `inputs:` list. The unknown field
        // must fail the strict view schema, not silently parse a view with no
        // input buffer.
        let error = serde_json::from_value::<ViewBinding>(json!({
            "widget": "text",
            "inputs": [ { "id": "a" }, { "id": "b" } ]
        }))
        .unwrap_err();
        assert!(
            error.to_string().contains("unknown field `inputs`"),
            "strict schema should identify the rejected plural field: {error}"
        );
    }

    #[test]
    fn namespaced_record_substitution_resolves_from_selection() {
        let affordance = json!({
            "invoke": { "plane": "ui", "facet": "selection",
                        "value": { "thread": "{record.thread_id}" } }
        });
        let record = json!({ "thread_id": "T-1", "status": "running" });
        let invoke = resolve_affordance_invoke(
            &affordance,
            Producer::Selection,
            &Payload::Selection(&record),
        )
        .expect("selection supplies record");
        assert_eq!(
            invoke,
            AffordanceInvoke::Ui {
                facet: "selection".into(),
                value: Some(json!({ "thread": "T-1" })),
                merge: None,
                open_view: None,
                drill: false,
            }
        );
    }

    #[test]
    fn affordance_eligibility_is_closed_bounded_and_record_driven() {
        let affordance = json!({
            "visible_when": {"field": "state", "equals": "pending"},
            "enabled_when": {"field": "requested.accept_allowed", "equals": true},
            "disabled_reason": "This request cannot be accepted."
        });
        validate_affordance_eligibility(&affordance).unwrap();

        let disabled = affordance_eligibility(
            &affordance,
            &json!({"state": "pending", "requested": {"accept_allowed": false}}),
        );
        assert!(disabled.visible);
        assert!(!disabled.enabled);
        assert_eq!(
            disabled.disabled_reason.as_deref(),
            Some("This request cannot be accepted.")
        );

        let enabled = affordance_eligibility(
            &affordance,
            &json!({"state": "pending", "requested": {"accept_allowed": true}}),
        );
        assert!(enabled.visible && enabled.enabled);
        assert!(enabled.disabled_reason.is_none());

        let hidden = affordance_eligibility(
            &affordance,
            &json!({"state": "settled", "requested": {"accept_allowed": true}}),
        );
        assert!(!hidden.visible && !hidden.enabled);

        assert!(
            validate_affordance_eligibility(&json!({
                "enabled_when": {"field": "state", "not_equals": "settled"}
            }))
            .is_err()
        );
    }

    #[test]
    fn missing_runtime_placeholder_value_refuses_the_invoke() {
        let affordance = json!({
            "invoke": {
                "plane": "ui",
                "facet": "selection",
                "value": {"thread_id": "{record.thread_id}"}
            }
        });
        assert!(
            resolve_affordance_invoke(
                &affordance,
                Producer::Selection,
                &Payload::Selection(&json!({"status": "running"})),
            )
            .is_none(),
            "a missing selection field must not erase the target facet with null"
        );
    }

    #[test]
    fn ui_affordance_parses_merge_and_open_view() {
        // The drill-in shape: merge route facets from the row, then open a view.
        let affordance = json!({
            "invoke": {
                "plane": "ui",
                "facet": "input.route",
                "merge": { "thread": "{record.thread_id}", "chain_root": "{record.chain_root_id}" },
                "open_view": "view:ryeos/chain/timeline"
            }
        });
        let record = json!({ "thread_id": "T-9", "chain_root_id": "T-root" });
        let invoke = resolve_affordance_invoke(
            &affordance,
            Producer::Selection,
            &Payload::Selection(&record),
        )
        .expect("selection supplies record");
        assert_eq!(
            invoke,
            AffordanceInvoke::Ui {
                facet: "input.route".into(),
                value: None,
                merge: Some(json!({ "thread": "T-9", "chain_root": "T-root" })),
                open_view: Some("view:ryeos/chain/timeline".into()),
                drill: false,
            }
        );
    }

    #[test]
    fn rye_affordance_with_ref_parses_as_service_invoke() {
        // Row management: a `ref:` under the rye plane invokes a service with
        // args (reaching the daemon as parameters), not token dispatch.
        let affordance = json!({
            "invoke": {
                "plane": "rye",
                "ref": "service:commands/submit",
                "args": { "thread_id": "{record.thread_id}", "command_type": "cancel" }
            }
        });
        let record = json!({ "thread_id": "T-7" });
        let invoke = resolve_affordance_invoke(
            &affordance,
            Producer::Selection,
            &Payload::Selection(&record),
        )
        .expect("selection supplies record");
        assert_eq!(
            invoke,
            AffordanceInvoke::Service {
                item_ref: "service:commands/submit".into(),
                args: json!({ "thread_id": "T-7", "command_type": "cancel" }),
                notice: None,
            }
        );
    }

    #[test]
    fn service_affordance_preserves_missing_optional_arguments_as_null() {
        let affordance = json!({
            "invoke": {
                "plane": "rye",
                "ref": "service:test/watch-child",
                "args": {
                    "thread_id": "{record.thread_id}",
                    "child_thread_id": "{record.child_thread_id}"
                }
            }
        });
        let invoke = resolve_affordance_invoke(
            &affordance,
            Producer::Selection,
            &Payload::Selection(&json!({"thread_id": "T-parent"})),
        )
        .expect("the signed service schema decides whether a null argument is optional");
        assert_eq!(
            invoke,
            AffordanceInvoke::Service {
                item_ref: "service:test/watch-child".into(),
                args: json!({"thread_id": "T-parent", "child_thread_id": null}),
                notice: None,
            }
        );
    }

    #[test]
    fn value_substitution_resolves_from_input_submit() {
        let affordance = json!({
            "invoke": { "plane": "rye", "tokens": ["thread", "input"], "args": { "line": "{value}" } }
        });
        let invoke =
            resolve_affordance_invoke(&affordance, Producer::Input, &Payload::Input("hello world"))
                .expect("input supplies value");
        assert_eq!(
            invoke,
            AffordanceInvoke::Rye {
                tokens: vec!["thread".into(), "input".into()],
                args: json!({ "line": "hello world" }),
                notice: None,
            }
        );
    }

    #[test]
    fn token_substitution_preserves_typed_command_payload() {
        let affordance = json!({
            "invoke": {
                "plane": "rye",
                "ref": "service:commands/dispatch",
                "args": { "tokens": "{tokens}", "arguments": "{arguments}" }
            }
        });
        let tokens = vec!["thread".to_string(), "list".to_string()];
        let arguments = json!({"limit": 4});
        let invoke = resolve_affordance_invoke(
            &affordance,
            Producer::Tokens,
            &Payload::Tokens {
                tokens: &tokens,
                arguments: &arguments,
            },
        )
        .expect("token producer satisfies only the signed token template");
        assert_eq!(
            invoke,
            AffordanceInvoke::Service {
                item_ref: "service:commands/dispatch".into(),
                args: json!({"tokens":["thread","list"],"arguments":{"limit":4}}),
                notice: None,
            }
        );
    }

    #[test]
    fn binding_time_validation_fails_closed_when_producer_cannot_supply() {
        // An input submit cannot supply `{record.*}`.
        let affordance = json!({
            "invoke": { "plane": "ui", "facet": "selection", "value": { "x": "{record.thread_id}" } }
        });
        assert!(validate_affordance_placeholders(&affordance, Producer::Input).is_err());
        assert!(
            resolve_affordance_invoke(&affordance, Producer::Input, &Payload::Input("x")).is_none(),
            "unsuppliable placeholder must fail closed at resolution"
        );

        // A selection cannot supply `{value}`.
        let value_affordance = json!({
            "invoke": { "plane": "ui", "facet": "f", "value": { "x": "{value}" } }
        });
        assert!(validate_affordance_placeholders(&value_affordance, Producer::Selection).is_err());

        // No `{input}` alias — only `{value}`.
        let alias = json!({
            "invoke": { "plane": "ui", "facet": "f", "value": { "x": "{input}" } }
        });
        assert!(validate_affordance_placeholders(&alias, Producer::Input).is_err());
    }

    #[test]
    fn feeds_param_colliding_with_source_param_is_rejected() {
        // `feeds.param` names a param the source already declares: fails
        // closed, but VISIBLY — the binding is present and degraded with
        // the reason, never silently dropped.
        let surface = json!({
            "views": {
                "view:filter/collide": {
                    "widget": "rows",
                    "sources": { "default": { "ref": "service:x", "params": { "query": "@facet:selection.q" }, "collection": "items" } },
                    "input": { "id": "f", "feeds": { "param": "query" } }
                },
                "view:filter/ok": {
                    "widget": "rows",
                    "sources": { "default": { "ref": "service:x", "params": { "limit": 5 }, "collection": "items" } },
                    "input": { "id": "f", "feeds": { "param": "query" } }
                }
            }
        });
        let views = views_from_surface(Some(&surface));
        let collide = views
            .get("view:filter/collide")
            .expect("colliding binding is present, degraded — not dropped");
        assert!(
            collide
                .degraded
                .as_deref()
                .is_some_and(|m| m.contains("feeds.param") && m.contains("collides")),
            "the collision is reported as the degrade reason"
        );
        let ok = views.get("view:filter/ok").expect("non-colliding accepted");
        assert!(ok.degraded.is_none(), "non-colliding feeds is healthy");
    }

    #[test]
    fn selection_binding_parses_explicit_activate() {
        let binding: ViewBinding = serde_json::from_value(json!({
            "widget": "rows",
            "selection": { "activate": "open" },
            "affordances": [{ "id": "open", "invoke": { "plane": "ui", "facet": "active.thread", "value": "{record.thread_id}" } }]
        }))
        .unwrap();
        assert_eq!(binding.selection.unwrap().activate.as_deref(), Some("open"));
    }

    #[test]
    fn after_invoke_refresh_is_only_a_view_level_boolean() {
        for enabled in [true, false] {
            let binding: ViewBinding = serde_json::from_value(json!({
                "widget": "rows", "refresh": {"after_invoke": enabled}
            }))
            .unwrap();
            assert!(refresh_keys_error(&binding).is_none());
        }
        let binding: ViewBinding = serde_json::from_value(json!({
            "widget": "rows", "refresh": {"after_invoke": "true"}
        }))
        .unwrap();
        assert!(refresh_keys_error(&binding).is_some());
        let binding: ViewBinding = serde_json::from_value(json!({
            "widget": "rows", "sources": {"default": {
                "ref": "service:test/get", "refresh": {"after_invoke": true}
            }}
        }))
        .unwrap();
        assert!(refresh_keys_error(&binding).is_some());
    }

    #[test]
    fn saved_surface_operations_require_resolved_context_and_exact_companion() {
        let record = json!({"context":{"expected_revision":4}});
        for operation in ["save_active_surface", "save_particular_surface"] {
            let mut affordance = json!({"invoke":{
                "plane":"ui", "operation":operation,
                "value":"{record.context}", "persist_affordance":"persist"
            }});
            let parsed = resolve_affordance_invoke(
                &affordance,
                Producer::Selection,
                &Payload::Selection(&record),
            );
            let (context, companion) = match parsed.unwrap() {
                AffordanceInvoke::SaveActiveSurface {
                    context,
                    persist_affordance,
                }
                | AffordanceInvoke::SaveParticularSurface {
                    context,
                    persist_affordance,
                } => (context, persist_affordance),
                _ => panic!("Surface operation parsed as another operation"),
            };
            assert_eq!(context, record["context"]);
            assert_eq!(companion, "persist");
            assert!(
                resolve_affordance_invoke(
                    &affordance,
                    Producer::Selection,
                    &Payload::Selection(&json!({})),
                )
                .is_none()
            );
            for companion in ["", " persist", "persist\n"] {
                affordance["invoke"]["persist_affordance"] = json!(companion);
                assert!(
                    resolve_affordance_invoke(
                        &affordance,
                        Producer::Selection,
                        &Payload::Selection(&record),
                    )
                    .is_none()
                );
            }
        }
    }

    #[test]
    fn saved_set_operations_require_resolved_payload_and_explicit_companion() {
        let record = json!({"context": {"expected_revision": 4, "saved_view_sets": []}});
        let mut affordance = json!({"invoke": {
            "plane": "ui", "operation": "save_active_view_set",
            "value": "{record.context}", "persist_affordance": "persist"
        }});
        assert!(matches!(resolve_affordance_invoke(
            &affordance, Producer::Selection, &Payload::Selection(&record)
        ), Some(AffordanceInvoke::SaveActiveViewSet { context, persist_affordance })
            if context == record["context"] && persist_affordance == "persist"));
        assert!(
            resolve_affordance_invoke(
                &affordance,
                Producer::Selection,
                &Payload::Selection(&json!({}))
            )
            .is_none()
        );
        affordance["invoke"]
            .as_object_mut()
            .unwrap()
            .remove("persist_affordance");
        assert!(
            resolve_affordance_invoke(
                &affordance,
                Producer::Selection,
                &Payload::Selection(&record)
            )
            .is_none()
        );
    }

    #[test]
    fn malformed_composition_operation_cannot_fall_through_to_facet_write() {
        for operation in [Value::Null, json!(false), json!(42), json!("unknown")] {
            let affordance = json!({"invoke": {
                "plane": "ui", "operation": operation,
                "facet": "selection", "value": {"thread_id": "T-other"}
            }});
            assert!(
                resolve_affordance_invoke(
                    &affordance,
                    Producer::Selection,
                    &Payload::Selection(&json!({}))
                )
                .is_none()
            );
        }
        for companion in ["", " persist", "persist\n"] {
            let affordance = json!({"invoke": {
                "plane": "ui", "operation": "save_active_view_set",
                "persist_affordance": companion, "value": {}
            }});
            assert!(
                resolve_affordance_invoke(
                    &affordance,
                    Producer::Selection,
                    &Payload::Selection(&json!({}))
                )
                .is_none()
            );
        }
    }
}
