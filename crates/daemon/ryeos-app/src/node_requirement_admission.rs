//! Admission of the node guarantees a launch declares as data.
//!
//! An item's `requires.node` list and its declared credential kind's list
//! under `requires.credential_kinds`, and a structured-session profile's
//! `requires.controller` and `requires.credential_kinds`, name capabilities
//! the executing node must prove in its signed capability report. Each entry
//! is matched with Lillux `satisfies` against that report before any launch
//! side effect, and an unmet entry refuses the launch with the report's
//! reason for it. A hosted worker credential login, for one, needs a durable private
//! credential home here.
//!
//! A profile's `requires.lease` and `requires.guest` are not judged here:
//! external placement sends them to the lease adapter's admission before any
//! provider contact, and the guest list is judged against the guest's own
//! report when the guest channel delivers it.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use lillux::process_control::{CapabilityRequirement, HostCapabilities, satisfies};
use serde_json::Value;

/// The credential kind a dedicated-session start binds: it names a
/// credential profile, owner-bound files kept in a node-private credential
/// home. A workload whose profile does not declare this kind cannot be
/// started on a credential profile.
pub const CREDENTIAL_PROFILE_KIND: &str = "credential_profile";

/// Reads the node's current signed capability report as the capabilities it
/// provides and the reasons it lacks the others. The daemon composition root
/// supplies the reader; its own documentation states which facts it
/// re-observes at each read and which are the snapshot the node took when it
/// started.
pub struct NodeCapabilityReportReader {
    read: Box<dyn Fn() -> Result<HostCapabilities> + Send + Sync>,
}

impl NodeCapabilityReportReader {
    pub fn new(read: impl Fn() -> Result<HostCapabilities> + Send + Sync + 'static) -> Self {
        Self {
            read: Box::new(read),
        }
    }

    pub fn current(&self) -> Result<HostCapabilities> {
        (self.read)()
    }
}

/// What the node's signed capability report says about the node, as plain
/// data for a client to read. It is built only from a report that was read
/// back, whose digest and this node's signature verified, and that still
/// describes the running node.
#[derive(Debug, Clone)]
pub struct NodeReportFacts {
    /// Who signed the report (`fp:` form) and the digest the signature covers.
    pub signer: String,
    pub digest: String,
    /// When the node measured the facts, as the report records it. Nothing
    /// re-measures on a running node, so this is also how old they are.
    pub generated_at: String,
    /// The host class the node was set up under, and its profile if recorded.
    pub host_class: String,
    pub profile: Option<String>,
    /// `native` or `gvisor`.
    pub kernel_kind: String,
    pub floor_admitted: bool,
    pub floor_unmet: BTreeMap<String, String>,
    /// The proofs and refusals, as launch admission reads them.
    pub capabilities: HostCapabilities,
}

/// Reads the node's signed report as [`NodeReportFacts`]; supplied by the
/// daemon composition root beside [`NodeCapabilityReportReader`].
pub struct NodeReportFactsReader {
    read: Box<dyn Fn() -> Result<NodeReportFacts> + Send + Sync>,
}

impl NodeReportFactsReader {
    pub fn new(read: impl Fn() -> Result<NodeReportFacts> + Send + Sync + 'static) -> Self {
        Self {
            read: Box::new(read),
        }
    }
}

/// The report facts for a client, or `None` when this node was composed with
/// no reader. A failure is classified like a launch admission failure; see
/// [`is_report_unreadable`].
pub fn current_node_report_facts(
    state: &crate::state::AppState,
) -> Option<Result<NodeReportFacts>> {
    let reader = state.extensions.get::<NodeReportFactsReader>()?;
    Some((reader.read)().map_err(classify_report_failure))
}

/// Where admission finds the composition root's report reader: the daemon's
/// application state, or the extension bag that state carries.
pub trait NodeCapabilitySource {
    fn node_capability_report_reader(&self) -> Option<Arc<NodeCapabilityReportReader>>;
}

impl NodeCapabilitySource for crate::extension_state::ExtensionState {
    fn node_capability_report_reader(&self) -> Option<Arc<NodeCapabilityReportReader>> {
        self.get::<NodeCapabilityReportReader>()
    }
}

impl NodeCapabilitySource for crate::state::AppState {
    fn node_capability_report_reader(&self) -> Option<Arc<NodeCapabilityReportReader>> {
        self.extensions.node_capability_report_reader()
    }
}

/// The node's current capabilities from the composition root's report
/// reader. A node composed without one has no report to admit against, so
/// a launch that declares requirements is refused rather than admitted: a
/// [`NodeRequirementRefused`]. A reader failure is classified by
/// [`classify_report_failure`].
pub fn current_node_capabilities(state: &impl NodeCapabilitySource) -> Result<HostCapabilities> {
    let Some(reader) = state.node_capability_report_reader() else {
        bail!(NodeRequirementRefused::new(
            NodeRequirementRefusedCode::ReportAbsent,
            "launch refused: this node has no signed capability report to prove what the launch \
             requires",
        ));
    };
    reader.current().map_err(classify_report_failure)
}

/// Classify a report reader's failure by whether it can clear while this
/// daemon runs.
///
/// Only an I/O failure, or one the reader typed as a
/// [`NodeReportUnreadable`], can: the same report may read once the
/// filesystem answers again, so it is a [`NodeReportUnreadable`]. Every
/// other failure is a fact about the recorded report that no retry
/// changes until the node restarts and records a new one: no report is
/// recorded, its digest or signature does not verify, it is of a stale
/// format, or it describes another host or policy generation. Those, and
/// a failure the reader already typed as a refusal, are a
/// [`NodeRequirementRefused`].
fn classify_report_failure(error: anyhow::Error) -> anyhow::Error {
    if error.downcast_ref::<NodeRequirementRefused>().is_some() {
        return error;
    }
    let transient = error
        .chain()
        .any(|cause| cause.is::<NodeReportUnreadable>() || cause.is::<std::io::Error>());
    if transient {
        anyhow::Error::new(NodeReportUnreadable(format!("{error:#}")))
            .context("launch refused: read the node's signed capability report")
    } else {
        anyhow::Error::new(NodeRequirementRefused::new(
            NodeRequirementRefusedCode::ReportInvalid,
            format!(
                "launch refused: the node's signed capability report does not stand: {error:#}"
            ),
        ))
    }
}

/// Whether `error` is a node report that could not be read at this moment,
/// as opposed to a refusal or any other failure.
pub fn is_report_unreadable(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<NodeReportUnreadable>())
}

/// How long one execution's launch may keep meeting an unreadable report
/// before that unreadability refuses it.
pub const UNREADABLE_REPORT_RETRY_WINDOW: Duration = Duration::from_secs(10 * 60);

static UNREADABLE_REPORT_EPISODES: Mutex<UnreadableReportEpisodes> =
    Mutex::new(UnreadableReportEpisodes::new());

/// Bound the re-drives of one execution row whose launch admission keeps
/// meeting an unreadable report. A [`NodeReportUnreadable`] leaves a
/// recovered row recoverable, and its recovery owner re-drives it; once
/// the row has met one for [`UNREADABLE_REPORT_RETRY_WINDOW`] without a
/// readable report in between, its launch is refused instead.
///
/// The episode is held in this daemon process only. A restarted node
/// records a fresh signed report before it admits any work, so an episode
/// from before the restart says nothing about the report the next attempt
/// reads, and the row starts a new window.
pub fn bound_unreadable_report_retries<T>(row: &str, result: Result<T>) -> Result<T> {
    UNREADABLE_REPORT_EPISODES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .judge(row, Instant::now(), UNREADABLE_REPORT_RETRY_WINDOW, result)
}

/// The rows whose launch admission is meeting an unreadable report, each
/// with when it first met one and how many attempts have met one since.
#[derive(Debug, Default)]
pub struct UnreadableReportEpisodes {
    rows: BTreeMap<String, UnreadableReportEpisode>,
}

#[derive(Debug)]
struct UnreadableReportEpisode {
    since: Instant,
    last: Instant,
    attempts: u32,
}

impl UnreadableReportEpisodes {
    pub const fn new() -> Self {
        Self {
            rows: BTreeMap::new(),
        }
    }

    /// Judge one admission `result` for `row` at `now`. Any outcome other
    /// than an unreadable report ends the row's episode and is returned
    /// unchanged. An unreadable report is returned unchanged until the row
    /// has met one for `window`; it is then refused with how long and how
    /// often the report stayed unreadable.
    pub fn judge<T>(
        &mut self,
        row: &str,
        now: Instant,
        window: Duration,
        result: Result<T>,
    ) -> Result<T> {
        // An episode no attempt has touched for two windows belongs to a
        // row nothing re-drives any more.
        self.rows
            .retain(|_, episode| now.saturating_duration_since(episode.last) < window * 2);
        let error = match result {
            Ok(value) => {
                self.rows.remove(row);
                return Ok(value);
            }
            Err(error) if !is_report_unreadable(&error) => {
                self.rows.remove(row);
                return Err(error);
            }
            Err(error) => error,
        };
        let episode = self
            .rows
            .entry(row.to_owned())
            .or_insert(UnreadableReportEpisode {
                since: now,
                last: now,
                attempts: 0,
            });
        episode.last = now;
        episode.attempts = episode.attempts.saturating_add(1);
        let unreadable_for = now.saturating_duration_since(episode.since);
        if unreadable_for < window {
            return Err(error);
        }
        let attempts = episode.attempts;
        self.rows.remove(row);
        Err(anyhow::Error::new(NodeRequirementRefused::new(
            NodeRequirementRefusedCode::ReportUnreadablePersistent,
            format!(
                "launch refused: the node's signed capability report stayed unreadable for {}s \
                 across {attempts} launch attempts of {row}: {error:#}",
                unreadable_for.as_secs()
            ),
        )))
    }
}

/// The node's capability report could not be read at this moment. Unlike a
/// [`NodeRequirementRefused`], it is not a fact about what the node proves:
/// the same launch may be admitted once the report reads again, so it must
/// never permanently fail an execution that is otherwise recoverable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeReportUnreadable(pub String);

impl std::fmt::Display for NodeReportUnreadable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for NodeReportUnreadable {}

/// Which proof in the node's report met one requirement entry: the
/// capability name that met it (for a set, the first of its names that is
/// met), the grade it is proven at, and the provider that proved it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RequirementMetBy {
    pub name: String,
    pub grade: String,
    pub provider: String,
}

/// Every admitted requirement entry by list (`requires.node`,
/// `requires.credential_kinds.<kind>`) and then by entry label, with the
/// proof that met it. Empty when the item declares no requirement.
pub type RequirementsMet = BTreeMap<String, BTreeMap<String, RequirementMetBy>>;

/// A launch declares a guarantee this node does not prove. The text names
/// every unmet entry with the report's reason. It is a fact of this node:
/// launching again changes nothing until the node or the declaration does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRequirementRefused {
    /// Which cause refused the launch.
    pub code: NodeRequirementRefusedCode,
    /// The refusal in words, for people.
    pub message: String,
    /// Every requirement entry the node does not prove, for
    /// [`NodeRequirementRefusedCode::Unmet`]; empty for every other cause.
    pub unmet: Vec<UnmetRequirement>,
    /// Structured facts of a cause that names no unmet entry, such as the
    /// declared and bound credential kinds; `None` when it has none.
    pub facts: Option<Value>,
}

/// Why a launch's node requirements refused it. Each code names one cause,
/// and its text is the stable machine-readable form of that cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeRequirementRefusedCode {
    /// A declared entry is not met by what the node's report proves.
    Unmet,
    /// The node has no signed capability report to judge against.
    ReportAbsent,
    /// The node's signed capability report does not stand: it fails
    /// verification, is stale, or describes another host or policy
    /// generation.
    ReportInvalid,
    /// The node's report stayed unreadable past the bounded retry window.
    ReportUnreadablePersistent,
    /// The credential kinds a launch declares or binds cannot be judged: a
    /// declaration with more than one kind, or a binding that names no kind
    /// or one the declaration does not carry.
    CredentialKindRefused,
    /// The declared `requires` block is not a valid declaration.
    DeclarationInvalid,
}

impl NodeRequirementRefusedCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unmet => "node_requirement_unmet",
            Self::ReportAbsent => "node_capability_report_absent",
            Self::ReportInvalid => "node_capability_report_invalid",
            Self::ReportUnreadablePersistent => "node_capability_report_unreadable_persistent",
            Self::CredentialKindRefused => "node_requirement_credential_kind_refused",
            Self::DeclarationInvalid => "node_requirement_declaration_invalid",
        }
    }
}

/// One requirement entry the node does not prove, keyed the way
/// [`RequirementsMet`] keys the entries it does.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct UnmetRequirement {
    /// The list the entry is declared in (`requires.node`,
    /// `requires.credential_kinds.<kind>`, `requires.controller`).
    pub list: String,
    /// The entry's label within its list.
    pub label: String,
    /// The capability names of the entry: one for a single name, several
    /// for a set of which any one would have met it.
    pub names: Vec<String>,
    /// The report's reason the entry is unmet.
    pub reason: String,
}

impl NodeRequirementRefused {
    /// The refusal of a launch on a node whose enforced isolation holds no
    /// backend for a typed cause. Its unmet entries name the isolation
    /// guarantees the launch needs and the cause's reason, which names the
    /// fix.
    pub fn isolation_refusing(
        cause: ryeos_engine::isolation::IsolationRefusingCause,
        reason: &str,
    ) -> Self {
        let unmet = [
            ryeos_engine::isolation::ISOLATION_NAMESPACES,
            ryeos_engine::isolation::ISOLATION_ENFORCED,
        ]
        .into_iter()
        .map(|name| UnmetRequirement {
            list: "requires.node".to_owned(),
            label: name.to_owned(),
            names: vec![name.to_owned()],
            reason: reason.to_owned(),
        })
        .collect();
        Self {
            code: NodeRequirementRefusedCode::Unmet,
            message: format!(
                "launch refused: this node's isolation backend is unavailable: {reason}"
            ),
            unmet,
            facts: Some(serde_json::json!({ "isolation_refusing": cause })),
        }
    }

    /// A refusal that carries no unmet entries.
    pub fn new(code: NodeRequirementRefusedCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            unmet: Vec::new(),
            facts: None,
        }
    }

    /// This refusal with structured facts of its cause attached.
    pub fn with_facts(mut self, facts: Value) -> Self {
        self.facts = Some(facts);
        self
    }

    /// The structured details a refusal's record carries beside its code:
    /// every unmet entry, or the facts of a cause that names none. `None`
    /// when the cause carries neither.
    pub fn details(&self) -> Option<Value> {
        if self.unmet.is_empty() {
            return self.facts.clone();
        }
        Some(serde_json::json!({
            "unmet": serde_json::to_value(&self.unmet)
                .expect("unmet requirements always serialize"),
        }))
    }
}

impl std::fmt::Display for NodeRequirementRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for NodeRequirementRefused {}

/// Admit an item's `requires.node` list and its declared credential kind's
/// list against the node's current report. An item declares at most one
/// credential kind, the one its launch binds, so that kind's list is the one
/// judged and no other kind's ever stands in for it. An item that declares
/// neither list is admitted without reading the report.
pub fn admit_item_requirements(
    state: &impl NodeCapabilitySource,
    item_ref: &str,
    requires: &ryeos_bundle::runtime_authority::RuntimeRequires,
) -> Result<()> {
    admit_item_requirements_met_by(state, item_ref, requires).map(drop)
}

/// [`admit_item_requirements`], returning which proof met each entry so the
/// launch can record it.
pub fn admit_item_requirements_met_by(
    state: &impl NodeCapabilitySource,
    item_ref: &str,
    requires: &ryeos_bundle::runtime_authority::RuntimeRequires,
) -> Result<RequirementsMet> {
    if let Some(reason) =
        ryeos_bundle::runtime_authority::credential_kinds_refusal(&requires.credential_kinds)
    {
        bail!(
            NodeRequirementRefused::new(
                NodeRequirementRefusedCode::CredentialKindRefused,
                format!("launch refused: {item_ref}: {reason}"),
            )
            .with_facts(credential_kind_facts(
                requires.credential_kinds.keys().map(String::as_str),
                None,
            ))
        );
    }
    if requires.node.is_empty() && requires.credential_kinds.is_empty() {
        return Ok(RequirementsMet::new());
    }
    let view = current_node_capabilities(state)?;
    judge_item_requirements(item_ref, requires, &view)
}

fn judge_item_requirements(
    item_ref: &str,
    requires: &ryeos_bundle::runtime_authority::RuntimeRequires,
    view: &HostCapabilities,
) -> Result<RequirementsMet> {
    let kind_lists: Vec<(String, &[CapabilityRequirement])> = requires
        .credential_kinds
        .iter()
        .map(|(kind, entries)| {
            (
                format!("requires.credential_kinds.{kind}"),
                entries.as_slice(),
            )
        })
        .collect();
    let mut lists: Vec<(&str, &[CapabilityRequirement])> =
        vec![("requires.node", requires.node.as_slice())];
    lists.extend(
        kind_lists
            .iter()
            .map(|(list, entries)| (list.as_str(), *entries)),
    );
    refuse_unmet(item_ref, &lists, view)
}

/// The facts of a credential-kind refusal: the kinds the declaration
/// carries and the kind the launch binds, if it names one.
fn credential_kind_facts<'a>(
    declared: impl Iterator<Item = &'a str>,
    bound: Option<&str>,
) -> Value {
    serde_json::json!({
        "declared_kinds": declared.collect::<Vec<_>>(),
        "bound_kind": bound,
    })
}

/// Admit a structured-session profile's controller requirements while its
/// session is admitted, before any credential binding is known. A profile
/// that declares no placement requirements is admitted without reading the
/// report.
pub fn admit_structured_session_controller(
    state: &impl NodeCapabilitySource,
    contract: &Value,
) -> Result<()> {
    let Some(requirements) =
        ryeos_engine::structured_session_profile::placement_requirements(contract)?
    else {
        return Ok(());
    };
    let view = current_node_capabilities(state)?;
    refuse_unmet(
        &requirements.workload_class,
        &[("requires.controller", requirements.controller.as_slice())],
        &view,
    )
    .map(drop)
}

/// Admit a structured-session start: the controller requirements, and the
/// requirement list of exactly the credential kind the start's binding
/// names. A binding that names no kind, or a kind the profile does not
/// declare, is refused; no other declared kind is ever evaluated in its
/// place.
pub fn admit_structured_session_start(
    state: &impl NodeCapabilitySource,
    contract: &Value,
    binding_kind: Option<&str>,
) -> Result<()> {
    let Some(requirements) =
        ryeos_engine::structured_session_profile::placement_requirements(contract)?
    else {
        return Ok(());
    };
    let kind_requirements = select_credential_kind(&requirements, binding_kind)?;
    let kind_list = format!(
        "requires.credential_kinds.{}",
        binding_kind.unwrap_or_default()
    );
    let view = current_node_capabilities(state)?;
    refuse_unmet(
        &requirements.workload_class,
        &[
            ("requires.controller", requirements.controller.as_slice()),
            (kind_list.as_str(), kind_requirements),
        ],
        &view,
    )
    .map(drop)
}

fn select_credential_kind<'a>(
    requirements: &'a ryeos_engine::structured_session_profile::PlacementRequirements,
    binding_kind: Option<&str>,
) -> Result<&'a [CapabilityRequirement]> {
    let facts = credential_kind_facts(
        requirements.credential_kinds.keys().map(String::as_str),
        binding_kind,
    );
    let declared = requirements
        .credential_kinds
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    let Some(kind) = binding_kind else {
        return Err(NodeRequirementRefused::new(
            NodeRequirementRefusedCode::CredentialKindRefused,
            format!(
                "launch refused: {} supports credential kinds {declared}, and the launch's \
                 credential binding names no credential kind",
                requirements.workload_class
            ),
        )
        .with_facts(facts)
        .into());
    };
    match requirements.credential_kinds.get(kind) {
        Some(entries) => Ok(entries),
        None => Err(NodeRequirementRefused::new(
            NodeRequirementRefusedCode::CredentialKindRefused,
            format!(
                "launch refused: {} supports credential kinds {declared}; the launch's \
                 credential binding names {kind}, which it does not declare",
                requirements.workload_class
            ),
        )
        .with_facts(facts)
        .into()),
    }
}

/// Refuse when any entry of any list is unmet, naming each with its reason;
/// otherwise return which proof met each entry.
fn refuse_unmet(
    subject: &str,
    lists: &[(&str, &[CapabilityRequirement])],
    view: &HostCapabilities,
) -> Result<RequirementsMet> {
    let mut text = String::new();
    let mut unmet = Vec::new();
    for (list, entries) in lists {
        for (label, reason) in unmet_entries(entries, view) {
            text.push_str(&format!("\n  {list} {label}: {reason}"));
            let names: Vec<String> = entries
                .iter()
                .find(|entry| entry.label() == label)
                .map(|entry| entry.names().to_vec())
                .unwrap_or_default();
            unmet.push(UnmetRequirement {
                list: (*list).to_owned(),
                label,
                names,
                reason,
            });
        }
    }
    if text.is_empty() {
        return Ok(lists
            .iter()
            .filter(|(_, entries)| !entries.is_empty())
            .map(|(list, entries)| ((*list).to_owned(), met_entries(entries, view)))
            .collect());
    }
    let proven: Vec<&str> = view.provided.keys().map(String::as_str).collect();
    bail!(NodeRequirementRefused {
        code: NodeRequirementRefusedCode::Unmet,
        message: format!(
            "launch refused: this node cannot prove what {subject} requires{text}\n  this node \
             can prove: {}",
            if proven.is_empty() {
                "nothing".to_owned()
            } else {
                proven.join(", ")
            }
        ),
        unmet,
        facts: None,
    });
}

/// Each unmet entry, by its label, with the reason. A name is met only by
/// the exact named capability at a grade and from a provider the entry
/// accepts; a set is met by any one of its names.
fn unmet_entries(
    entries: &[CapabilityRequirement],
    view: &HostCapabilities,
) -> BTreeMap<String, String> {
    let mut unmet = BTreeMap::new();
    for entry in entries {
        let failures: Vec<(&str, String)> = entry
            .names()
            .iter()
            .map(|name| (name.as_str(), unmet_reason(entry, name, view)))
            .take_while(|(_, reason)| reason.is_some())
            .map(|(name, reason)| (name, reason.unwrap_or_default()))
            .collect();
        if failures.len() < entry.names().len() {
            continue;
        }
        let reason = match failures.as_slice() {
            [(_, reason)] if !entry.is_set() => reason.clone(),
            _ => format!(
                "none of its names is met; {}",
                failures
                    .iter()
                    .map(|(name, reason)| format!("{name}: {reason}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        };
        unmet.insert(entry.label(), reason);
    }
    unmet
}

/// Each met entry, by its label, with the first of its names that is met
/// and that name's proof.
fn met_entries(
    entries: &[CapabilityRequirement],
    view: &HostCapabilities,
) -> BTreeMap<String, RequirementMetBy> {
    entries
        .iter()
        .filter_map(|entry| {
            entry.names().iter().find_map(|name| {
                let evidence = view.provided.get(name.as_str())?;
                satisfies(entry, name, evidence).ok()?;
                Some((
                    entry.label(),
                    RequirementMetBy {
                        name: name.clone(),
                        grade: evidence.source.as_str().to_owned(),
                        provider: evidence.provider.clone(),
                    },
                ))
            })
        })
        .collect()
}

fn unmet_reason(
    entry: &CapabilityRequirement,
    name: &str,
    view: &HostCapabilities,
) -> Option<String> {
    match view.provided.get(name) {
        Some(evidence) => satisfies(entry, name, evidence)
            .err()
            .map(|mismatch| format!("{mismatch} ({})", evidence.basis)),
        None => Some(
            view.missing
                .get(name)
                .cloned()
                .unwrap_or_else(|| format!("this node's report does not name {name}")),
        ),
    }
}

/// Fixtures that state a test node's environment. Only tests and test support
/// reference them; a production composition builds its reader from the node's
/// signed report.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use super::*;
    use lillux::process_control::{HOST_PROVIDER, ProofSource};

    use crate::extension_state::ExtensionState;

    /// A capability view providing `provided` at the given grade and refusing
    /// `missing` with its reason.
    pub fn view(provided: &[(&str, ProofSource)], missing: &[(&str, &str)]) -> HostCapabilities {
        let mut view = HostCapabilities::default();
        for (name, source) in provided {
            view.provide(name, source.clone(), HOST_PROVIDER, "fixture basis");
        }
        for (name, reason) in missing {
            view.refuse(name, *reason);
        }
        view
    }

    /// The extension bag the daemon's application state carries, with the
    /// composition root's report reader registered over `report`.
    pub fn node_reporting(report: HostCapabilities) -> ExtensionState {
        let extensions = ExtensionState::new();
        extensions.insert(Arc::new(NodeCapabilityReportReader::new(move || {
            Ok(report.clone())
        })));
        extensions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use lillux::process_control::{CapabilityRequirementSpec, HOST_PROVIDER, ProofSource};
    use serde_json::json;

    use crate::extension_state::ExtensionState;

    use super::test_support::{node_reporting, view};

    /// A node whose recorded report no longer describes it.
    fn node_with_stale_report() -> ExtensionState {
        let extensions = ExtensionState::new();
        extensions.insert(Arc::new(NodeCapabilityReportReader::new(|| {
            anyhow::bail!("the recorded node capability report is stale: the host restarted")
        })));
        extensions
    }

    /// A node whose report cannot be read at this moment.
    fn node_with_unreadable_report() -> ExtensionState {
        let extensions = ExtensionState::new();
        extensions.insert(Arc::new(NodeCapabilityReportReader::new(|| {
            Err(anyhow::Error::new(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "the state directory did not answer",
            ))
            .context("open the recorded node capability report"))
        })));
        extensions
    }

    /// The `requires` block of one shipped worker execution, read from the
    /// signed bundle file itself.
    fn shipped_requires(file: &str) -> ryeos_bundle::runtime_authority::RuntimeRequires {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/codex/.ryeos/worker-executions/codex")
            .join(file);
        let document: serde_yaml::Value =
            serde_yaml::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let requires = serde_json::to_value(&document["requires"]).unwrap();
        ryeos_bundle::runtime_authority::parse_runtime_requires_block(&requires)
            .unwrap_or_else(|reason| panic!("{}: {reason}", path.display()))
    }

    fn login_requires() -> ryeos_bundle::runtime_authority::RuntimeRequires {
        shipped_requires("login.yaml")
    }

    fn refusal(error: anyhow::Error) -> String {
        error
            .downcast_ref::<NodeRequirementRefused>()
            .unwrap_or_else(|| panic!("not a requirement refusal: {error:#}"))
            .message
            .clone()
    }

    fn login_node() -> HostCapabilities {
        view(
            &[
                ("credential:private_home", ProofSource::Trusted),
                ("persistence:durable_state", ProofSource::Trusted),
                ("time", ProofSource::Measured),
            ],
            &[],
        )
    }

    #[test]
    fn the_shipped_logins_declare_one_credential_profile_kind() {
        for file in ["login.yaml", "trusted-login.yaml"] {
            let requires = shipped_requires(file);
            let node: Vec<String> = requires.node.iter().map(|entry| entry.label()).collect();
            assert_eq!(node, ["persistence:durable_state", "time"], "{file}");
            assert_eq!(
                requires.credential_kinds.keys().collect::<Vec<_>>(),
                [CREDENTIAL_PROFILE_KIND],
                "{file}"
            );
            let kind: Vec<String> = requires.credential_kinds[CREDENTIAL_PROFILE_KIND]
                .iter()
                .map(|entry| entry.label())
                .collect();
            assert_eq!(kind, ["credential:private_home"], "{file}");
            admit_item_requirements(&node_reporting(login_node()), file, &requires).unwrap();
        }
    }

    #[test]
    fn admission_records_which_proof_met_each_entry() {
        let mut report = login_node();
        report.provide(
            "recovery:scope",
            ProofSource::ProviderAttested,
            "fixture-provider",
            "fixture basis",
        );
        let mut requires = login_requires();
        requires
            .node
            .push(CapabilityRequirement::Spec(CapabilityRequirementSpec {
                name: None,
                any_of: vec![
                    "recovery:enclosure_trusted_init".into(),
                    "recovery:scope".into(),
                ],
                accept: vec!["provider_attested".into()],
                providers: Vec::new(),
            }));
        let met =
            admit_item_requirements_met_by(&node_reporting(report), "login", &requires).unwrap();
        let met_by = |list: &str, label: &str| {
            let met = &met[list][label];
            (met.name.as_str(), met.grade.as_str(), met.provider.as_str())
        };
        assert_eq!(
            met_by("requires.node", "time"),
            ("time", "measured", HOST_PROVIDER)
        );
        assert_eq!(
            met_by("requires.node", "persistence:durable_state"),
            ("persistence:durable_state", "trusted", HOST_PROVIDER)
        );
        assert_eq!(
            met_by(
                "requires.node",
                "any_of(recovery:enclosure_trusted_init, recovery:scope)"
            ),
            ("recovery:scope", "provider_attested", "fixture-provider")
        );
        assert_eq!(
            met_by(
                "requires.credential_kinds.credential_profile",
                "credential:private_home"
            ),
            ("credential:private_home", "trusted", HOST_PROVIDER)
        );
        assert_eq!(met.len(), 2);
        assert_eq!(met["requires.node"].len(), 3);
        // An item that declares nothing records nothing.
        assert!(
            admit_item_requirements_met_by(
                &ExtensionState::new(),
                "plain",
                &ryeos_bundle::runtime_authority::RuntimeRequires::default(),
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn item_requirements_refuse_with_the_reports_missing_reason() {
        let report = view(
            &[
                ("persistence:durable_state", ProofSource::Trusted),
                ("time", ProofSource::Measured),
            ],
            &[(
                "credential:private_home",
                "credential home root: group-writable",
            )],
        );
        let text = refusal(
            admit_item_requirements(
                &node_reporting(report),
                "worker_execution:codex/login",
                &login_requires(),
            )
            .unwrap_err(),
        );
        assert!(
            text.starts_with(
                "launch refused: this node cannot prove what worker_execution:codex/login requires"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "requires.credential_kinds.credential_profile credential:private_home: credential \
                 home root: group-writable"
            ),
            "{text}"
        );
        assert!(!text.contains("requires.node"), "{text}");
        assert!(
            text.contains("this node can prove: persistence:durable_state, time"),
            "{text}"
        );
    }

    #[test]
    fn a_weaker_grade_does_not_meet_a_measured_entry() {
        let report = view(
            &[
                ("credential:private_home", ProofSource::Trusted),
                ("persistence:durable_state", ProofSource::Trusted),
                ("time", ProofSource::Trusted),
            ],
            &[],
        );
        let text = refusal(
            admit_item_requirements(
                &node_reporting(report),
                "worker_execution:codex/login",
                &login_requires(),
            )
            .unwrap_err(),
        );
        assert!(text.contains("requires.node time:"), "{text}");
        assert!(!text.contains("persistence:durable_state:"), "{text}");
        assert!(text.contains("(fixture basis)"), "{text}");
    }

    #[test]
    fn an_item_with_requirements_is_refused_without_a_current_report() {
        let missing = refusal_text(
            admit_item_requirements(&ExtensionState::new(), "login", &login_requires())
                .unwrap_err(),
        );
        assert!(
            missing.contains("this node has no signed capability report"),
            "{missing}"
        );
        let stale = refusal_text(
            admit_item_requirements(&node_with_stale_report(), "login", &login_requires())
                .unwrap_err(),
        );
        assert!(stale.contains("the host restarted"), "{stale}");
        // No report at all, and a report that no longer describes this
        // node, are facts no retry changes while the daemon runs: both are
        // refusals. Only a report that could not be read now is typed
        // apart, so it never stands in for a refusal.
        let missing = admit_item_requirements(&ExtensionState::new(), "login", &login_requires())
            .unwrap_err();
        assert!(
            missing.downcast_ref::<NodeRequirementRefused>().is_some(),
            "{missing:#}"
        );
        let stale = admit_item_requirements(&node_with_stale_report(), "login", &login_requires())
            .unwrap_err();
        assert!(
            stale.downcast_ref::<NodeRequirementRefused>().is_some(),
            "{stale:#}"
        );
        assert!(!is_report_unreadable(&stale), "{stale:#}");
        let unreadable =
            admit_item_requirements(&node_with_unreadable_report(), "login", &login_requires())
                .unwrap_err();
        assert!(
            unreadable
                .downcast_ref::<NodeRequirementRefused>()
                .is_none(),
            "{unreadable:#}"
        );
        assert!(is_report_unreadable(&unreadable), "{unreadable:#}");
        let text = refusal_text(unreadable);
        assert!(
            text.contains("read the node's signed capability report"),
            "{text}"
        );
        assert!(
            text.contains("the state directory did not answer"),
            "{text}"
        );
        // An item that declares nothing is admitted without any report.
        admit_item_requirements(
            &ExtensionState::new(),
            "plain",
            &ryeos_bundle::runtime_authority::RuntimeRequires::default(),
        )
        .unwrap();
    }

    #[test]
    fn an_item_declaring_several_credential_kinds_is_refused_unjudged() {
        let mut requires = login_requires();
        requires.credential_kinds.insert(
            "provider_env".to_owned(),
            vec![CapabilityRequirement::from("secrets:provider_env")],
        );
        let text = refusal(
            admit_item_requirements(&node_reporting(login_node()), "login", &requires).unwrap_err(),
        );
        assert!(text.contains("may declare at most 1"), "{text}");
    }

    fn refusal_text(error: anyhow::Error) -> String {
        format!("{error:#}")
    }

    #[test]
    fn a_set_is_met_by_any_name_and_refused_with_every_reason() {
        let entry = CapabilityRequirement::Spec(CapabilityRequirementSpec {
            name: None,
            any_of: vec![
                "recovery:enclosure_trusted_init".into(),
                "recovery:scope".into(),
            ],
            accept: Vec::new(),
            providers: Vec::new(),
        });
        let met = view(&[("recovery:scope", ProofSource::Measured)], &[]);
        assert!(unmet_entries(std::slice::from_ref(&entry), &met).is_empty());
        let unmet = unmet_entries(
            std::slice::from_ref(&entry),
            &view(
                &[],
                &[
                    ("recovery:enclosure_trusted_init", "no enclosure"),
                    ("recovery:scope", "no scope"),
                ],
            ),
        );
        assert_eq!(
            unmet["any_of(recovery:enclosure_trusted_init, recovery:scope)"],
            "none of its names is met; recovery:enclosure_trusted_init: no enclosure; recovery:scope: no scope"
        );
    }

    fn refusal_of(error: &anyhow::Error) -> &NodeRequirementRefused {
        error
            .downcast_ref::<NodeRequirementRefused>()
            .unwrap_or_else(|| panic!("not a requirement refusal: {error:#}"))
    }

    #[test]
    fn a_job_guarantee_the_node_cannot_enforce_is_refused_with_a_structured_unmet_entry() {
        for (name, reason) in [
            (
                "limits:job_memory",
                "no delegated subtree holds a memory ceiling",
            ),
            (
                "isolation:job_controls",
                "this host cannot hide the cgroup filesystem from a job",
            ),
        ] {
            let requires = ryeos_bundle::runtime_authority::parse_runtime_requires_block(
                &json!({"node": [{"name": name, "accept": ["measured", "trusted"]}]}),
            )
            .unwrap();
            let node = node_reporting(view(&[("time", ProofSource::Measured)], &[(name, reason)]));
            let error = admit_item_requirements(&node, "tool:fixture/job", &requires).unwrap_err();
            let refused = refusal_of(&error);
            assert_eq!(refused.code.as_str(), "node_requirement_unmet");
            assert_eq!(
                refused.unmet,
                [UnmetRequirement {
                    list: "requires.node".to_owned(),
                    label: name.to_owned(),
                    names: vec![name.to_owned()],
                    reason: reason.to_owned(),
                }]
            );
            assert!(
                refused
                    .message
                    .contains(&format!("requires.node {name}: {reason}")),
                "{}",
                refused.message
            );
            assert_eq!(
                refused.details().unwrap()["unmet"][0]["names"],
                json!([name])
            );
        }
    }

    #[test]
    fn every_unmet_entry_is_listed_by_its_list_label_names_and_reason() {
        let mut requires = login_requires();
        requires
            .node
            .push(CapabilityRequirement::Spec(CapabilityRequirementSpec {
                name: None,
                any_of: vec!["recovery:a".into(), "recovery:b".into()],
                accept: Vec::new(),
                providers: Vec::new(),
            }));
        let node = node_reporting(view(
            &[("time", ProofSource::Measured)],
            &[("credential:private_home", "not private")],
        ));
        let error = admit_item_requirements(&node, "login", &requires).unwrap_err();
        let unmet = &refusal_of(&error).unmet;
        let lists: Vec<(&str, &str)> = unmet
            .iter()
            .map(|entry| (entry.list.as_str(), entry.label.as_str()))
            .collect();
        assert_eq!(
            lists,
            [
                ("requires.node", "any_of(recovery:a, recovery:b)"),
                ("requires.node", "persistence:durable_state"),
                (
                    "requires.credential_kinds.credential_profile",
                    "credential:private_home"
                ),
            ]
        );
        assert_eq!(unmet[0].names, ["recovery:a", "recovery:b"]);
        assert_eq!(unmet[2].reason, "not private");
    }

    #[test]
    fn each_cause_that_is_not_an_unmet_entry_has_its_own_code() {
        let code = |error: anyhow::Error| refusal_of(&error).code.as_str();
        // No signed report, and no reader at all.
        let absent = admit_item_requirements(&ExtensionState::new(), "login", &login_requires())
            .unwrap_err();
        assert_eq!(
            refusal_of(&absent).code.as_str(),
            "node_capability_report_absent"
        );
        assert!(refusal_of(&absent).unmet.is_empty());
        // A report that does not stand.
        let invalid =
            admit_item_requirements(&node_with_stale_report(), "login", &login_requires())
                .unwrap_err();
        assert_eq!(code(invalid), "node_capability_report_invalid");
        // A declaration of several credential kinds.
        let mut several = login_requires();
        several.credential_kinds.insert(
            "provider_env".to_owned(),
            vec![CapabilityRequirement::from("secrets:provider_env")],
        );
        let error =
            admit_item_requirements(&node_reporting(login_node()), "login", &several).unwrap_err();
        let refused = refusal_of(&error);
        assert_eq!(
            refused.code.as_str(),
            "node_requirement_credential_kind_refused"
        );
        assert_eq!(
            refused.details().unwrap(),
            json!({"declared_kinds": ["credential_profile", "provider_env"], "bound_kind": null})
        );
        // A binding that names no credential kind, and one that is not declared.
        let contract = remote_contract();
        let error = admit_structured_session_start(&node_reporting(login_node()), &contract, None)
            .unwrap_err();
        let refused = refusal_of(&error);
        assert_eq!(
            refused.code.as_str(),
            "node_requirement_credential_kind_refused"
        );
        assert_eq!(
            refused.details().unwrap(),
            json!({"declared_kinds": ["credential_profile", "provider_env"], "bound_kind": null})
        );
        let error = admit_structured_session_start(
            &node_reporting(login_node()),
            &contract,
            Some("unknown_kind"),
        )
        .unwrap_err();
        let refused = refusal_of(&error);
        assert_eq!(
            refused.code.as_str(),
            "node_requirement_credential_kind_refused"
        );
        assert_eq!(
            refused.details().unwrap(),
            json!({
                "declared_kinds": ["credential_profile", "provider_env"],
                "bound_kind": "unknown_kind",
            })
        );
    }

    fn remote_contract() -> Value {
        json!({
            "external_candidate": {"schema": 7},
            "requires": {
                "workload_class": "codex.authoring.remote",
                "controller": [
                    {"name": "persistence:durable_state", "accept": ["measured", "provider_attested", "trusted"]},
                    "time",
                ],
                "credential_kinds": {
                    "credential_profile": [
                        {"name": "credential:private_home", "accept": ["measured", "provider_attested", "trusted"]},
                    ],
                    "provider_env": [{"name": "secrets:provider_env", "accept": ["provider_attested"]}],
                },
                "lease": ["lease.create_bound"],
            },
        })
    }

    #[test]
    fn structured_session_start_evaluates_only_the_bound_kind() {
        let node = node_reporting(view(
            &[
                ("credential:private_home", ProofSource::Trusted),
                ("persistence:durable_state", ProofSource::Trusted),
                ("time", ProofSource::Measured),
            ],
            &[(
                "secrets:provider_env",
                "declared names absent at startup: OPENAI_API_KEY",
            )],
        ));
        let contract = remote_contract();
        admit_structured_session_start(&node, &contract, Some(CREDENTIAL_PROFILE_KIND)).unwrap();
        // The API-key kind is never satisfied by the profile kind's proof.
        let text = refusal(
            admit_structured_session_start(&node, &contract, Some("provider_env")).unwrap_err(),
        );
        assert!(
            text.contains(
                "requires.credential_kinds.provider_env secrets:provider_env: declared names \
                 absent at startup: OPENAI_API_KEY"
            ),
            "{text}"
        );
        assert!(text.contains("codex.authoring.remote"), "{text}");
        // The lease list is judged at placement by the lease adapter, not
        // here: an unattested lease name does not refuse the start.
        assert!(!text.contains("lease.create_bound"), "{text}");
    }

    #[test]
    fn structured_session_start_refuses_an_unnamed_or_undeclared_kind() {
        let node = node_reporting(view(&[], &[]));
        let contract = remote_contract();
        let text = refusal(admit_structured_session_start(&node, &contract, None).unwrap_err());
        assert!(text.contains("names no credential kind"), "{text}");
        let text = refusal(
            admit_structured_session_start(&node, &contract, Some("device_token")).unwrap_err(),
        );
        assert!(
            text.contains(
                "supports credential kinds credential_profile, provider_env; the launch's \
                 credential binding names device_token, which it does not declare"
            ),
            "{text}"
        );
    }

    #[test]
    fn structured_session_controller_refusal_names_the_report_reason() {
        let node = node_reporting(view(
            &[
                ("credential:private_home", ProofSource::Trusted),
                ("time", ProofSource::Measured),
            ],
            &[("persistence:durable_state", "app root is on tmpfs")],
        ));
        let contract = remote_contract();
        for error in [
            admit_structured_session_controller(&node, &contract).unwrap_err(),
            admit_structured_session_start(&node, &contract, Some(CREDENTIAL_PROFILE_KIND))
                .unwrap_err(),
        ] {
            let text = refusal(error);
            assert!(
                text.contains(
                    "requires.controller persistence:durable_state: app root is on tmpfs"
                ),
                "{text}"
            );
        }
        // The controller admission judges no credential kind: the missing
        // provider environment does not refuse it once the controller holds.
        let held = node_reporting(login_node());
        admit_structured_session_controller(&held, &contract).unwrap();
    }

    #[test]
    fn structured_session_admission_is_refused_without_a_current_report() {
        let contract = remote_contract();
        for node in [
            ExtensionState::new(),
            node_with_stale_report(),
            node_with_unreadable_report(),
        ] {
            let controller =
                refusal_text(admit_structured_session_controller(&node, &contract).unwrap_err());
            assert!(controller.starts_with("launch refused:"), "{controller}");
            let start = refusal_text(
                admit_structured_session_start(&node, &contract, Some(CREDENTIAL_PROFILE_KIND))
                    .unwrap_err(),
            );
            assert!(start.starts_with("launch refused:"), "{start}");
        }
        // A profile that declares nothing is admitted without any report.
        admit_structured_session_controller(&ExtensionState::new(), &json!({})).unwrap();
        admit_structured_session_start(&ExtensionState::new(), &json!({}), None).unwrap();
    }

    #[test]
    fn an_unreadable_report_defers_a_row_only_for_the_retry_window() {
        let window = Duration::from_secs(600);
        let start = Instant::now();
        let unreadable = || -> Result<()> {
            admit_item_requirements(&node_with_unreadable_report(), "login", &login_requires())
        };
        let mut episodes = UnreadableReportEpisodes::new();
        // Inside the window the row stays recoverable at every attempt.
        for minute in [0, 4, 9] {
            let error = episodes
                .judge(
                    "T-row",
                    start + Duration::from_secs(minute * 60),
                    window,
                    unreadable(),
                )
                .unwrap_err();
            assert!(is_report_unreadable(&error), "{error:#}");
        }
        // Another row's episode is its own.
        let other = episodes
            .judge(
                "T-other",
                start + Duration::from_secs(10 * 60),
                window,
                unreadable(),
            )
            .unwrap_err();
        assert!(is_report_unreadable(&other), "{other:#}");
        // Once the row has met an unreadable report for the whole window,
        // its launch is refused, plainly and permanently.
        let refused = episodes
            .judge(
                "T-row",
                start + Duration::from_secs(10 * 60),
                window,
                unreadable(),
            )
            .unwrap_err();
        assert!(!is_report_unreadable(&refused), "{refused:#}");
        assert_eq!(
            refused
                .downcast_ref::<NodeRequirementRefused>()
                .map(|refusal| refusal.code.as_str()),
            Some("node_capability_report_unreadable_persistent")
        );
        let text = refused
            .downcast_ref::<NodeRequirementRefused>()
            .unwrap_or_else(|| panic!("not a refusal: {refused:#}"))
            .message
            .clone();
        assert!(
            text.contains("stayed unreadable for 600s across 4 launch attempts of T-row"),
            "{text}"
        );
        assert!(
            text.contains("the state directory did not answer"),
            "{text}"
        );

        // A readable report in between ends the episode: the next
        // unreadable report opens a new window.
        let mut episodes = UnreadableReportEpisodes::new();
        episodes
            .judge("T-row", start, window, unreadable())
            .unwrap_err();
        episodes
            .judge("T-row", start + Duration::from_secs(300), window, Ok(()))
            .unwrap();
        let error = episodes
            .judge(
                "T-row",
                start + Duration::from_secs(700),
                window,
                unreadable(),
            )
            .unwrap_err();
        assert!(is_report_unreadable(&error), "{error:#}");
        // So does a refusal, which is returned unchanged.
        let stale = admit_item_requirements(&node_with_stale_report(), "login", &login_requires());
        let error = episodes
            .judge("T-row", start + Duration::from_secs(1400), window, stale)
            .unwrap_err();
        assert!(
            error.downcast_ref::<NodeRequirementRefused>().is_some(),
            "{error:#}"
        );
        let error = episodes
            .judge(
                "T-row",
                start + Duration::from_secs(1500),
                window,
                unreadable(),
            )
            .unwrap_err();
        assert!(is_report_unreadable(&error), "{error:#}");
    }
}
