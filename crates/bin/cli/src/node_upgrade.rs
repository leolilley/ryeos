//! `ryeos node upgrade`: one checked path that brings an existing node onto
//! newly installed binaries and a newly installed bundle tree.
//!
//! The verb observes the node with read-only detectors, turns what they found
//! into an ordered plan of exact commands, and prints that plan with a digest.
//! Detectors never change anything, never escalate privilege and never start a
//! daemon. The plan builder is a pure function over [`Facts`], so the plan can
//! be reproduced from the same facts and executed step by step later.
//!
//! The plan, in order: stop the node, retire and set up the host association
//! when it is stale, one `ryeos init` that replaces whatever the new install
//! needs replaced, the runtime-store epoch reset, clearing a restart
//! inhibition, then `ryeos node doctor` and `ryeos start`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Parser;
use serde::Serialize;
use serde_json::json;

use crate::lifecycle_commands::{ReportedLocalFailure, parse_byte_size, parse_or_render_help};

/// Refusal code: the plan holds a finding no step can cure.
pub const CODE_PLAN_BLOCKED: &str = "upgrade_plan_blocked";
/// Refusal code: the apply reached a step that needs administrator rights.
pub const CODE_STOPPED_AT_ADMINISTRATOR_STEP: &str = "upgrade_stopped_at_administrator_step";
/// Refusal code: a step the apply ran failed.
pub const CODE_STEP_FAILED: &str = "upgrade_step_failed";
/// Refusal code: a destructive or trust-bearing step needs its own flag.
pub const CODE_FLAG_REQUIRED: &str = "upgrade_flag_required";
/// Refusal code: a daemon is running, and the apply never stops one.
pub const CODE_NODE_RUNNING: &str = "upgrade_node_running";
/// Refusal code: a step the apply would run still has a value to supply.
pub const CODE_STEP_INCOMPLETE: &str = "upgrade_step_incomplete";
/// Refusal code: the confirmed digest is not the plan observed now, or the
/// plan observed between two steps no longer ends with the confirmed steps
/// still to run.
pub const CODE_PLAN_CHANGED: &str = "upgrade_plan_changed";
/// Refusal code: a changed operator section that is judged wider, or has no
/// judge, or that `ryeos init` cannot decide alone, has no `--keep-section` or
/// `--reset-section` choice.
pub const CODE_SECTION_CHOICE_REQUIRED: &str = "upgrade_section_choice_required";
pub const CODE_SECTION_CHOICE_INVALID: &str = "upgrade_section_choice_invalid";
/// Refusal code: another apply holds the node's upgrade lock.
pub const CODE_UPGRADE_IN_PROGRESS: &str = ryeos_node::upgrade_lock::CODE_UPGRADE_IN_PROGRESS;

/// Refusal code: `ryeos start` found a pending upgrade the operator must
/// apply first.
pub const CODE_UPGRADE_REQUIRED: &str = "node_upgrade_required";
/// Refusal code: a check could not read what it needs, so no plan can be
/// trusted until the cause is fixed.
pub const CODE_CHECK_FAILED: &str = "node_upgrade_check_failed";

/// Blocker kinds that mean a check itself failed, rather than a finding.
const CHECK_FAILED_KINDS: &[&str] = &[
    "runtime_epoch_unreadable",
    "profile_identity_invalid",
    "profile_identity_unverifiable",
    "substrate_identity_unreadable",
    "policy_generation_unreadable",
    "bundle_check_failed",
    "source_kinds_unreadable",
    "stored_record_check_failed",
];

/// The longest value text a plan note carries for one section value.
const SECTION_VALUE_LIMIT: usize = 400;

/// The word printed where a value a step needs has not been supplied.
const MISSING: &str = "MISSING";

// ── Facts ───────────────────────────────────────────────────────────────

/// What the detectors observed about one node and one install. Everything the
/// plan depends on is here; building the plan reads nothing else.
#[derive(Debug, Clone)]
pub struct Facts {
    pub app_root: PathBuf,
    /// The bundle tree the install wrote, which `ryeos init` reads.
    pub source: PathBuf,
    /// Whether `--source` was passed, so the apply command can repeat it.
    pub source_explicit: bool,
    /// A daemon is running (or starting, or failed and not yet stopped).
    pub running: bool,
    /// The host values the operator passed on this command line.
    pub host_flags: HostValues,
    pub host_binding: HostBinding,
    pub journal: JournalState,
    /// Whether the installed bundle manifests verify and capture offline.
    pub bundles: Health,
    /// Whether the node's signed policy generation loads.
    pub policy: Health,
    /// How the installed bundles compare with the same-named bundles of the
    /// new bundle tree, or why they could not be compared.
    pub bundle_drift: Observed<BundleDrift>,
    /// The installed bundles whose commands have no current admission record,
    /// split by whether the policy names them (an init admits those), or why
    /// that could not be read.
    pub unadmitted_bundles: Observed<UnadmittedBundles>,
    /// Whether the profile the policy generation was built from still ships
    /// the content it had then.
    pub profile_drift: ProfileDrift,
    /// The content digest of the node's current signed policy generation
    /// (`None` when the node has none yet), or why it could not be read. This
    /// names the generation a policy replacement would replace.
    pub policy_generation: Observed<Option<String>>,
    /// The digest of the shipped profile a policy replacement would install
    /// (`None` when no profile is named yet), or why it could not be read and
    /// verified. Init profiles live outside every bundle directory, so the
    /// bundle identities do not cover them.
    pub shipped_profile_digest: Observed<Option<String>>,
    /// The node's policy sections set against the shipped profile a policy
    /// replacement would install, or why the shipped profile could not be
    /// read. Read whether or not the drift detectors run, so a replacement
    /// planned for any reason can name the sections it changes.
    pub policy_sections: Observed<PolicySections>,
    /// The policy sections the node checks against the installed kinds when
    /// it starts, each in the body the replacement would leave (the shipped
    /// one when adopted, the node's own when carried), checked against the
    /// kinds of the new bundle tree: the section name and the check's error
    /// for each body that fails. An error means the new tree's kinds could not
    /// be read. Empty when no shipped profile is named.
    pub policy_kind_check: Observed<Vec<(String, String)>>,
    /// The same check for an init that changes bundles and leaves the policy
    /// generation as it is: the kind-checked sections of the node's current
    /// generation, checked against the kinds of the bundle set the node would
    /// hold afterwards (the tree's bundles, plus the installed bundles the
    /// tree does not carry, which an init without a profile leaves in place).
    pub bundles_kind_check: Observed<Vec<(String, String)>>,
    /// The substrate identity the node recorded when it was initialized.
    pub recorded_substrate: Observed<RecordedSubstrate>,
    /// The sections the operator named to keep or reset on this command line.
    pub section_choices: SectionChoices,
    /// The identity digest of the native binaries now installed.
    pub new_substrate_digest: Observed<String>,
    /// The operator-schema epoch stamped on the runtime store; `None` when
    /// the node has no runtime store yet.
    pub stored_epoch: Observed<Option<u32>>,
    pub current_epoch: u32,
    /// A restart-inhibition record is present (or unreadable).
    pub restart_inhibited: bool,
    /// The node-stored records whose schema this build refuses, or why a
    /// store could not be read well enough to tell.
    pub stored_records: Observed<Vec<StoredRecordFinding>>,
    /// The capabilities of the operation table the first holder's grant lacks,
    /// with the digest `ryeos init` accepts to add them; none when it lacks
    /// nothing or the node's own identity and grants cannot be read here.
    pub first_holder_additions: Option<crate::node_upgrade_first_holder::FirstHolderAdditions>,
    /// The digest the operator passed to confirm that list.
    pub first_holder_scope_confirmation: Option<String>,
}

/// One node-stored record this build refuses for its schema. Nothing in the
/// plan can rewrite it, so the operator cures it by the step named here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoredRecordFinding {
    /// What the record is: `principal pin`, `principal-pin store`,
    /// `principal record`, `calibration platform evidence`,
    /// `accounting ledger`, `provider config tariff`,
    /// `provider config charge cap`, `key link`, `registry pin`,
    /// `remote pin`, `authorized-key grant`, `admission token` or
    /// `node hook source`.
    pub record_kind: &'static str,
    /// The file that holds it.
    pub file: String,
    /// The schema identity found there.
    pub found: String,
    /// The schema identity this build reads.
    pub expected: String,
    /// What the operator does about it.
    pub cure: String,
}

impl StoredRecordFinding {
    fn describe(&self) -> String {
        format!(
            "{} {} is at schema {}, this build reads {}; {}",
            self.record_kind, self.file, self.found, self.expected, self.cure
        )
    }
}

/// Policy sections the operator named to keep (carry the installed policy) or
/// reset (take the shipped profile's), passed to the plan's init exactly as
/// `ryeos init` takes them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SectionChoices {
    pub keep: BTreeSet<String>,
    pub reset: BTreeSet<String>,
}

impl SectionChoices {
    fn decided(&self, section: &str) -> bool {
        self.keep.contains(section) || self.reset.contains(section)
    }
}

/// A fact that could not be observed carries the reason instead.
pub type Observed<T> = std::result::Result<T, String>;

/// The four values `ryeos node host setup` needs. Each is optional so the same
/// type carries flags as given, values read from a binding, and the resolved
/// set a step prints.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct HostValues {
    pub node_memory_bytes: Option<u64>,
    pub node_processes: Option<u32>,
    pub controller_reserve_bytes: Option<u64>,
    pub controller_oom_score_adj: Option<i16>,
}

/// What the node's host association looks like to an unprivileged reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostBinding {
    /// The node never ran host setup.
    Absent,
    /// The binding reads under the current schema.
    Current { values: HostValues },
    /// The binding was written under an older schema; it is never read.
    Stale,
    /// The binding could not be read as this account.
    Unreadable { reason: String },
}

/// The state of the host upgrade journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalState {
    /// No upgrade is open.
    None,
    /// An upgrade reached restore-ready; the existing state machine finishes it.
    RestoreReady,
    /// An upgrade is open and has not reached restore-ready.
    Open { phase: String },
    /// The journal exists but could not be read.
    Unreadable { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    Sound,
    NeedsReplacement { reason: String },
}

/// One bundle's installed and shipped versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVersions {
    pub name: String,
    pub installed: String,
    pub source: String,
}

impl BundleVersions {
    fn text(&self) -> String {
        format!("{} {} -> {}", self.name, self.installed, self.source)
    }
}

/// The signed-manifest content digests of one bundle name, installed and
/// shipped, so a same-version bundle whose content changed is still seen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleIdentityFact {
    pub name: String,
    pub installed_digest: Option<String>,
    pub source_digest: Option<String>,
}

/// How the installed bundles compare with the new bundle tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleDrift {
    /// Installed and shipped identities differ and the shipped version is not
    /// older.
    pub differing: Vec<BundleVersions>,
    /// The shipped version is older than the installed one.
    pub older: Vec<BundleVersions>,
    /// The shipped manifest does not verify under the node's trust: the bundle
    /// name and the reason.
    pub unverified: Vec<(String, String)>,
    /// Installed bundles whose own manifest could not be read; the bundle
    /// check reports those, and they are not compared.
    pub installed_unreadable: Vec<String>,
    /// Shipped and not installed.
    pub source_only: Vec<String>,
    /// The shipped-only bundles whose manifest does not verify under the
    /// node's trust: the bundle name and the reason.
    pub source_only_unverified: Vec<(String, String)>,
    /// The bundles an init that carries the node's profile installs, when that
    /// profile could be read; `None` means an init installs every bundle of
    /// the tree.
    pub profile_bundles: Option<Vec<String>>,
    /// The signed-manifest content digest of each installed and each shipped
    /// bundle, by name in sorted order. A shipped digest is present only for a
    /// manifest that verified under the node's trust.
    pub identities: Vec<BundleIdentityFact>,
    /// Installed and not shipped.
    pub installed_only: Vec<String>,
}

/// How one shipped bundle manifest relates to the installed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BundleRelation {
    Same,
    Differs,
    Older,
}

/// Compare the installed and the shipped manifest identity of one bundle. The
/// shipped one is older only when both versions are comparable and the shipped
/// one is lower; a version that is not comparable is never judged older.
fn relate_bundle(
    installed: &ryeos_engine::plan_builder::SignedBundleManifestIdentity,
    shipped: &ryeos_engine::plan_builder::SignedBundleManifestIdentity,
) -> BundleRelation {
    if installed == shipped {
        return BundleRelation::Same;
    }
    let comparable =
        |version: &str| ryeos_engine::bundle_requirement::ComparableVersion::parse(version);
    match (comparable(&shipped.version), comparable(&installed.version)) {
        (Some(shipped), Some(installed)) if shipped < installed => BundleRelation::Older,
        _ => BundleRelation::Differs,
    }
}

/// What reading the node's policy sections against the shipped profile found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicySections {
    /// No shipped profile is named, so there is nothing to compare with.
    NoProfile,
    /// The node's current policy generation could not be read, not even
    /// meaning-blind from its signed files, so its sections cannot be listed.
    GenerationUnreadable { reason: String },
    /// The sections the node holds that the shipped profile does not carry
    /// as the node has them.
    Listed {
        /// Whether the generation carries the record of operator-applied
        /// sections.
        operator_record: bool,
        own_sections: Vec<OwnSection>,
    },
}

/// A policy section the node holds that the shipped profile does not carry
/// as the node has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnSection {
    pub name: String,
    pub difference: SectionDifference,
    /// A section the replacement carries (recorded as operator-applied, or of
    /// unrecorded origin) is judged node-against-shipped: does the node grant
    /// more than the shipped profile. A section the replacement retakes from
    /// the profile is judged shipped-against-node: does the shipped value
    /// grant more than the node has now. A section the profile lacks is not
    /// judged. A section only the shipped profile carries (new in this
    /// release) is judged shipped-against-nothing: does it grant anything.
    pub judgement: Judgement,
    /// The section type has a judge but a body it compares does not read as
    /// that section; the wider verdict is then "could not be judged", not a
    /// finding about what the body grants.
    pub unparsed: bool,
    /// The node's current body, as compact canonical JSON, truncated; `absent`
    /// for a section new in this release.
    pub node_value: String,
    /// The shipped profile's body in the same form; `None` when the profile
    /// has no such section.
    pub shipped_value: Option<String>,
    /// The node's current body in full, for digests.
    pub node_body: serde_json::Value,
    /// The shipped profile's body in full; `None` when the profile has no
    /// such section.
    pub shipped_body: Option<serde_json::Value>,
    /// Recorded as applied by the operator; `None` when the generation
    /// predates the record and cannot say.
    pub applied_by_operator: Option<bool>,
}

/// A section type's verdict on whether the change the replacement makes
/// grants more: for a carried section the node's body against the shipped
/// one, for a retaken section the shipped body against the node's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judgement {
    /// The section type declares no judge, or there is nothing to compare.
    NotJudged,
    Wider,
    NotWider,
}

impl OwnSection {
    /// The replacement takes this section from the shipped profile.
    fn retaken(&self) -> bool {
        self.applied_by_operator == Some(false)
    }

    fn verdict_text(&self) -> &'static str {
        if self.unparsed {
            return "could not be judged: the body does not parse";
        }
        match (self.judgement, self.retaken(), self.difference) {
            (Judgement::Wider, _, SectionDifference::NewInRelease) => {
                "the shipped value is WIDER than having no such section"
            }
            (Judgement::NotWider, _, SectionDifference::NewInRelease) => {
                "not wider than having no such section"
            }
            (Judgement::NotJudged, _, SectionDifference::NewInRelease) => "not judged for widening",
            (Judgement::Wider, true, _) => "the shipped value is WIDER than the node's",
            (Judgement::Wider, false, _) => "WIDER than the shipped profile",
            (Judgement::NotWider, _, _) => "not wider",
            (Judgement::NotJudged, _, SectionDifference::DiffersFromProfile) => {
                "differs, not judged for widening"
            }
            (Judgement::NotJudged, _, SectionDifference::NotInProfile) => "not judged for widening",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionDifference {
    NotInProfile,
    DiffersFromProfile,
    /// Only the shipped profile carries it: the replacement adds a section
    /// the node does not have.
    NewInRelease,
}

/// Whether the profile the policy generation was built from still ships the
/// content it had then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileDrift {
    /// Nothing could be compared; the reason says why.
    NotChecked { reason: String },
    /// The shipped profile could not be read or does not verify under the
    /// node's trust.
    SourceUnverified { reason: String },
    /// The node's record of the profile is present and cannot be trusted.
    Invalid { reason: String },
    /// The node's record is present but the node's trust registry cannot be
    /// loaded, so neither the shipped profile nor the generation can be
    /// verified.
    Unverifiable { reason: String },
    /// The shipped profile has the digest the generation was built from.
    Unchanged,
    /// The shipped profile's digest differs from the recorded one.
    Changed {
        node_profile: String,
        recorded_digest: String,
        shipped_digest: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordedSubstrate {
    pub image_digest: String,
    pub protocol: u32,
    pub node_profile: Option<String>,
    pub host_class: Option<String>,
}

// ── Plan ────────────────────────────────────────────────────────────────

/// The init flag that makes an init step replace the node's policy
/// generation. The plan builder writes it and the apply keys the
/// not-re-applied record and the destructive-flag check on it, so all of
/// them read this one name.
const INIT_REPLACES_POLICY_FLAG: &str = "--replace-node-policy-generation";

/// Whether a plan step is an init that replaces the policy generation.
fn step_replaces_policy_generation(step: &Step) -> bool {
    step.kind == "init" && step.argv.iter().any(|arg| arg == INIT_REPLACES_POLICY_FLAG)
}

/// One command of the plan. `argv` is the exact command line; a value the
/// operator still has to supply is the word `MISSING` and its flag is listed
/// in `missing`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    pub kind: &'static str,
    pub title: String,
    pub argv: Vec<String>,
    /// The step needs administrator rights.
    pub administrator: bool,
    pub missing: Vec<String>,
    /// What the step costs or what the operator must do afterwards.
    pub notes: Vec<String>,
}

/// A finding no step can cure; the plan cannot be applied while one exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Blocker {
    pub kind: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Plan {
    pub app_root: PathBuf,
    pub source: PathBuf,
    /// One line per detector result, whether or not it needs a step.
    pub findings: Vec<String>,
    pub steps: Vec<Step>,
    pub blockers: Vec<Blocker>,
    /// The detector facts the steps were derived from.
    pub facts: serde_json::Value,
    /// Flags to repeat on the apply command so it reproduces this plan.
    pub apply_flags: Vec<String>,
    /// The changed operator sections that still need a `--keep-section` or
    /// `--reset-section` choice.
    pub section_choices_needed: Vec<String>,
}

impl Plan {
    /// Nothing to do: no step and no blocker.
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty() && self.blockers.is_empty()
    }
}

/// Choose the four host values: a flag wins; otherwise a binding that is
/// current supplies the value; a stale, unreadable or absent binding never
/// does.
pub fn resolve_host_values(flags: &HostValues, binding: &HostBinding) -> HostValues {
    let current = match binding {
        HostBinding::Current { values } => Some(values),
        _ => None,
    };
    HostValues {
        node_memory_bytes: flags
            .node_memory_bytes
            .or(current.and_then(|c| c.node_memory_bytes)),
        node_processes: flags
            .node_processes
            .or(current.and_then(|c| c.node_processes)),
        controller_reserve_bytes: flags
            .controller_reserve_bytes
            .or(current.and_then(|c| c.controller_reserve_bytes)),
        controller_oom_score_adj: flags
            .controller_oom_score_adj
            .or(current.and_then(|c| c.controller_oom_score_adj)),
    }
}

fn path_arg(path: &Path) -> String {
    path.display().to_string()
}

/// Append `--flag [value]` unless the flag is already on the command line.
fn add_flag(argv: &mut Vec<String>, flag: &str, value: Option<&str>) {
    if argv.iter().any(|arg| arg == flag) {
        return;
    }
    argv.push(flag.to_owned());
    if let Some(value) = value {
        argv.push(value.to_owned());
    }
}

fn step(kind: &'static str, title: &str, argv: Vec<String>) -> Step {
    Step {
        kind,
        title: title.to_owned(),
        argv,
        administrator: false,
        missing: Vec::new(),
        notes: Vec::new(),
    }
}

fn host_setup_step(app: &str, values: &HostValues) -> Step {
    let mut argv: Vec<String> = ["ryeos", "node", "host", "setup", "--confirm", "--app-root"]
        .iter()
        .map(|part| (*part).to_owned())
        .collect();
    argv.push(app.to_owned());
    // A value not given is derived by host setup from the node's profile.
    let mut value = |flag: &str, given: Option<String>| {
        if let Some(given) = given {
            argv.push(flag.to_owned());
            argv.push(given);
        }
    };
    value(
        "--node-memory-bytes",
        values.node_memory_bytes.map(|v| v.to_string()),
    );
    value(
        "--node-processes",
        values.node_processes.map(|v| v.to_string()),
    );
    value(
        "--controller-reserve-bytes",
        values.controller_reserve_bytes.map(|v| v.to_string()),
    );
    value(
        "--controller-oom-score-adj",
        values.controller_oom_score_adj.map(|v| v.to_string()),
    );
    let mut setup = step("host_setup", "set up the host association again", argv);
    setup.administrator = true;
    setup
}

/// Build the plan from the facts. Pure: the same facts give the same plan.
pub fn build_plan(facts: &Facts) -> Plan {
    let app = path_arg(&facts.app_root);
    let source = path_arg(&facts.source);
    let mut findings = Vec::new();
    let mut blockers = Vec::new();
    // Steps between "stop" and "doctor": everything that changes the node.
    let mut work: Vec<Step> = Vec::new();

    // Host association.
    let mut host_path = "none";
    let mut host_values = None;
    match &facts.host_binding {
        HostBinding::Absent => {
            findings.push("host binding: none (the node never ran host setup)".to_owned());
        }
        HostBinding::Current { .. } => {
            host_path = "current";
            findings.push(
                "host binding: current; a supervised daemon replacement is carried by the host upgrade journal"
                    .to_owned(),
            );
        }
        HostBinding::Unreadable { reason } => {
            host_path = "unreadable";
            findings.push(format!(
                "host binding: could not be read without administrator rights ({reason}); no host step planned"
            ));
        }
        HostBinding::Stale => {
            host_path = "stale";
            findings.push(
                "host binding: written under an older schema; it is retired and set up again"
                    .to_owned(),
            );
            let mut retire = step(
                "host_retire",
                "retire the stale host association",
                ["ryeos", "node", "host", "retire", "--confirm", "--app-root"]
                    .iter()
                    .map(|part| (*part).to_owned())
                    .chain([app.clone()])
                    .collect(),
            );
            retire.administrator = true;
            work.push(retire);
            let values = resolve_host_values(&facts.host_flags, &facts.host_binding);
            let setup = host_setup_step(&app, &values);
            host_values = Some(values);
            work.push(setup);
        }
    }

    // Host upgrade journal.
    match &facts.journal {
        JournalState::None => {}
        JournalState::RestoreReady => {
            findings.push("host upgrade journal: restore-ready".to_owned());
        }
        JournalState::Open { phase } => blockers.push(Blocker {
            kind: "host_upgrade_journal_open",
            detail: format!(
                "a host upgrade is open in phase `{phase}` and has not reached restore-ready; finish the open upgrade, or retire the host association with `ryeos node host retire --confirm --app-root {app}`"
            ),
        }),
        JournalState::Unreadable { reason } => blockers.push(Blocker {
            kind: "host_upgrade_journal_unreadable",
            detail: format!(
                "the host upgrade journal could not be read ({reason}); finish the open upgrade, or retire the host association with `ryeos node host retire --confirm --app-root {app}`"
            ),
        }),
    }

    // Bundles, policy generation and substrate identity merge into one init.
    let mut init_reasons: Vec<String> = Vec::new();
    let mut init_notes: Vec<String> = Vec::new();
    let mut init_missing: Vec<String> = Vec::new();
    let mut replace_policy = false;
    let mut replace_substrate = false;
    let mut section_choices_needed: Vec<String> = Vec::new();

    match &facts.bundles {
        Health::Sound => findings.push("installed bundles: verify and load offline".to_owned()),
        Health::NeedsReplacement { reason } => {
            findings.push(format!("installed bundles: need replacement ({reason})"));
            init_reasons.push(format!("bundles need replacement from {source}: {reason}"));
        }
    }
    match &facts.unadmitted_bundles {
        Ok(found) if found.admitted_by_init.is_empty() && found.not_named.is_empty() => {
            findings.push("installed bundles' commands: admitted".to_owned());
        }
        Ok(found) => {
            if !found.admitted_by_init.is_empty() {
                let list = found.admitted_by_init.join(", ");
                findings.push(format!(
                    "installed bundles' commands: not admitted ({list})"
                ));
                init_reasons.push(format!(
                    "the commands of these installed bundles are not admitted, and init admits them: {list}"
                ));
            }
            for left in &found.not_named {
                findings.push(format!(
                    "installed bundle `{}`: its commands are not admitted and stay set aside ({}: {}); {}",
                    left.bundle, left.code, left.reason, left.repair
                ));
            }
        }
        Err(reason) => {
            findings.push(format!(
                "installed bundles' commands: admission records could not be read ({reason})"
            ));
            init_reasons.push(format!(
                "the admission records of the installed bundles could not be read ({reason}); init admits them"
            ));
        }
    }
    match &facts.policy {
        Health::Sound => findings.push("policy generation: loads".to_owned()),
        Health::NeedsReplacement { reason } => {
            findings.push(format!("policy generation: does not load ({reason})"));
            replace_policy = true;
            init_notes.push(
                "the policy generation is replaced by the shipped profile; policy sections you applied yourself must be re-applied afterwards"
                    .to_owned(),
            );
        }
    }
    match &facts.bundle_drift {
        Err(reason) => {
            findings.push(format!(
                "installed bundles against the new bundle tree: check failed ({reason})"
            ));
            blockers.push(Blocker {
                kind: "bundle_check_failed",
                detail: format!(
                    "the installed bundles could not be compared with the bundle tree {source}: {reason}"
                ),
            });
        }
        Ok(drift) => {
            for (name, reason) in &drift.unverified {
                findings.push(format!(
                    "source bundle {name}: the manifest does not verify under the node's trust ({reason})"
                ));
                blockers.push(Blocker {
                    kind: "upgrade_source_unverified",
                    detail: format!(
                        "the manifest of bundle `{name}` in {source} does not verify under this node's trust, so it is neither compared nor installed: {reason}"
                    ),
                });
            }
            for older in &drift.older {
                findings.push(format!(
                    "source bundle {}: version {} is older than the installed {}",
                    older.name, older.source, older.installed
                ));
                blockers.push(Blocker {
                    kind: "upgrade_source_older",
                    detail: format!(
                        "bundle `{}` in {source} is version {}, older than the installed version {}; an install never replaces a bundle with an older one. Install a bundle tree at least as new as the node's",
                        older.name, older.source, older.installed
                    ),
                });
            }
            if !drift.differing.is_empty() {
                let list = drift
                    .differing
                    .iter()
                    .map(BundleVersions::text)
                    .collect::<Vec<_>>()
                    .join(", ");
                findings.push(format!(
                    "installed bundles: differ from the new bundle tree ({list})"
                ));
                if drift.older.is_empty() && drift.unverified.is_empty() {
                    init_reasons.push(format!("bundles differ from {source}: {list}"));
                }
            } else if drift.older.is_empty() && drift.unverified.is_empty() {
                findings.push("installed bundles: match the new bundle tree".to_owned());
            }
            if !drift.installed_unreadable.is_empty() {
                findings.push(format!(
                    "not compared: installed bundles whose manifest could not be read ({})",
                    drift.installed_unreadable.join(", ")
                ));
            }
            if !drift.source_only.is_empty() {
                findings.push(format!(
                    "bundles in the new tree and not installed: {}",
                    drift.source_only.join(", ")
                ));
            }
            if !drift.installed_only.is_empty() {
                findings.push(format!(
                    "bundles installed and not in the new tree: {}",
                    drift.installed_only.join(", ")
                ));
            }
        }
    }
    // The profile named by the record of what the generation was built from,
    // used for the replacement when the substrate identity names none.
    let mut record_profile: Option<String> = None;
    match &facts.profile_drift {
        ProfileDrift::NotChecked { reason } => {
            findings.push(format!("not checked: policy profile ({reason})"));
        }
        ProfileDrift::SourceUnverified { reason } => {
            findings.push(format!(
                "policy profile: the shipped profile cannot be read or verified ({reason})"
            ));
            blockers.push(Blocker {
                kind: "upgrade_source_unverified",
                detail: format!(
                    "the shipped policy profile in {source} cannot be read or does not verify under this node's trust, so it is neither compared nor installed: {reason}"
                ),
            });
        }
        ProfileDrift::Invalid { reason } => {
            findings.push(format!("policy profile identity: invalid ({reason})"));
            blockers.push(Blocker {
                kind: "profile_identity_invalid",
                detail: format!(
                    "the node's record of the profile its policy generation was built from cannot be trusted: {reason}"
                ),
            });
        }
        ProfileDrift::Unverifiable { reason } => {
            findings.push(format!(
                "policy profile identity: cannot be verified ({reason})"
            ));
            blockers.push(Blocker {
                kind: "profile_identity_unverifiable",
                detail: format!(
                    "the node's record of the profile its policy generation was built from is present, and the node's trust registry cannot be loaded to check the shipped profile against it: {reason}"
                ),
            });
        }
        ProfileDrift::Unchanged => findings.push(
            "policy profile: the shipped profile is unchanged since the generation was built"
                .to_owned(),
        ),
        ProfileDrift::Changed {
            node_profile,
            recorded_digest,
            shipped_digest,
        } => {
            findings.push(format!(
                "policy generation: built from profile `{node_profile}` whose shipped content changed ({recorded_digest} -> {shipped_digest})"
            ));
            replace_policy = true;
            record_profile = Some(node_profile.clone());
            init_notes.push(format!(
                "the policy generation is replaced from the shipped profile `{node_profile}`; sections recorded as applied by the operator are carried over and every other section is retaken from the profile"
            ));
        }
    }
    match (&facts.recorded_substrate, &facts.new_substrate_digest) {
        (_, Err(reason)) => {
            findings.push(format!(
                "substrate identity: new binaries unreadable ({reason})"
            ));
            blockers.push(Blocker {
                kind: "substrate_identity_unknown",
                detail: format!(
                    "the identity of the newly installed native binaries could not be computed: {reason}"
                ),
            });
        }
        (Err(reason), Ok(new)) => {
            findings.push(format!(
                "substrate identity: new {new}; the recorded identity is unreadable ({reason}); no replacement planned"
            ));
            blockers.push(Blocker {
                kind: "substrate_identity_unreadable",
                detail: format!(
                    "the node's recorded substrate identity could not be read: {reason}"
                ),
            });
        }
        (Ok(recorded), Ok(new)) if recorded.image_digest == *new => {
            findings.push(format!("substrate identity: unchanged ({new})"));
        }
        (Ok(recorded), Ok(new)) => {
            findings.push(format!(
                "substrate identity: recorded {} -> new {new}",
                recorded.image_digest
            ));
            if recorded.protocol != ryeos_node::native_substrate::NATIVE_SUBSTRATE_PROTOCOL {
                blockers.push(Blocker {
                    kind: "substrate_protocol_differs",
                    detail: format!(
                        "the recorded substrate protocol is {} and the native substrate offers {}; a node's substrate protocol does not change",
                        recorded.protocol,
                        ryeos_node::native_substrate::NATIVE_SUBSTRATE_PROTOCOL
                    ),
                });
            } else {
                replace_substrate = true;
                replace_policy = true;
                init_notes.push(format!(
                    "the recorded substrate identity {} is replaced by {new}",
                    recorded.image_digest
                ));
                init_notes.push(
                    "the policy generation is replaced by the shipped profile; policy sections you applied yourself must be re-applied afterwards"
                        .to_owned(),
                );
            }
        }
    }

    if let Some(both) = facts
        .section_choices
        .keep
        .intersection(&facts.section_choices.reset)
        .next()
    {
        blockers.push(Blocker {
            kind: "upgrade_section_choice_conflict",
            detail: format!("section `{both}` is named both to keep and to reset"),
        });
    }
    // The reason the shipped profile cannot be used, from whichever fact
    // observed it; one blocker names it however many facts carry it.
    let mut profile_unverified: Option<&String> = None;
    if replace_policy {
        match &facts.policy_sections {
            Err(reason) => profile_unverified = Some(reason),
            // Neither the substrate identity nor a profile record names the
            // profile the node was initialised from, so the sections the
            // replacement would carry, retake or drop cannot be compared.
            Ok(PolicySections::NoProfile) => {
                findings.push(
                    "policy sections: no init profile is recorded for this node, so a policy replacement cannot be compared with one"
                        .to_owned(),
                );
                blockers.push(Blocker {
                    kind: "policy_profile_unnamed",
                    detail: "a policy replacement is needed, but this node records no init profile to compare its sections with; replace the policy generation by hand with `ryeos init --node-profile <the profile it was initialised from> --host-class <its host class> --replace-node-policy-generation --confirm-node-policy-generation-replacement`, naming each of your own sections with --keep-section or --reset-section".to_owned(),
                });
            }
            Ok(PolicySections::GenerationUnreadable { reason }) => {
                findings.push(format!(
                    "policy generation: unreadable for the section comparison ({reason})"
                ));
                blockers.push(Blocker {
                    kind: "policy_generation_unreadable",
                    detail: format!(
                        "the node's current policy generation could not be read to compare its sections with the shipped profile: {reason}"
                    ),
                });
            }
            Ok(PolicySections::Listed {
                operator_record,
                own_sections,
            }) => {
                section_notes_and_choices(
                    facts,
                    *operator_record,
                    own_sections,
                    &mut init_notes,
                    &mut section_choices_needed,
                );
                for section in own_sections.iter().filter(|section| {
                    section.difference == SectionDifference::NewInRelease
                        && facts.section_choices.keep.contains(&section.name)
                }) {
                    blockers.push(Blocker {
                        kind: CODE_SECTION_CHOICE_INVALID,
                        detail: format!(
                            "section `{}` is new in this release, so the node has nothing to keep; name it with --reset-section to adopt the shipped value",
                            section.name
                        ),
                    });
                }
            }
        }
    }
    // The node refuses to start when a kind-checked policy section does not
    // fit its installed kinds, so the check runs whenever the init changes
    // the policy (the replacement's bodies against the profile's bundles) or
    // the bundles (the generation as it stands against the bundle set left
    // installed).
    let kind_check = if replace_policy {
        Some((&facts.policy_kind_check, "the replacement would leave"))
    } else if !init_reasons.is_empty() {
        Some((&facts.bundles_kind_check, "the node holds"))
    } else {
        None
    };
    if let Some((check, whose)) = kind_check {
        match check {
            Err(reason) => blockers.push(Blocker {
                kind: "source_kinds_unreadable",
                detail: format!(
                    "the kinds of the bundle set the node would hold after the install could not be read to check the policy {whose}: {reason}"
                ),
            }),
            Ok(unfit) => {
                for (section, error) in unfit {
                    blockers.push(Blocker {
                        kind: "upgrade_policy_unfit_for_kinds",
                        detail: format!(
                            "the `{section}` policy {whose} does not fit the kinds of the bundle set the node would hold after the install, so the node would refuse to start: {error}"
                        ),
                    });
                }
            }
        }
    }
    if !replace_policy {
        section_choices_needed.clear();
    } else {
        if profile_unverified.is_none() {
            profile_unverified = facts.shipped_profile_digest.as_ref().err();
        }
        if let Some(reason) = profile_unverified {
            blockers.push(Blocker {
                kind: "upgrade_source_unverified",
                detail: format!(
                    "the shipped policy profile the replacement would install cannot be read or does not verify under this node's trust: {reason}"
                ),
            });
        }
    }
    if let Some(additions) = &facts.first_holder_additions {
        init_reasons.push(format!(
            "the first holder's grant lacks {} capabilit{} of the operation table",
            additions.scopes.len(),
            if additions.scopes.len() == 1 {
                "y"
            } else {
                "ies"
            }
        ));
        match facts.first_holder_scope_confirmation.as_deref() {
            Some(given) if given == additions.confirmation => {}
            Some(_) => blockers.push(Blocker {
                kind: "upgrade_scope_confirmation_mismatch",
                detail: format!(
                    "--confirm-first-holder-scope-additions is not the digest of the list the first holder's grant lacks; the digest to confirm is {}",
                    additions.confirmation
                ),
            }),
            None => findings.push(format!(
                "the first holder's grant lacks: {}; this upgrade adds none of them. To add them, signed with the first holder's key, run `ryeos node upgrade --confirm-first-holder-scope-additions {}`, or `ryeos init --confirm-first-holder-scope-additions {}`",
                additions.scopes.join(", "),
                additions.confirmation,
                additions.confirmation
            )),
        }
    }
    if !init_reasons.is_empty() || replace_policy || replace_substrate {
        let mut argv: Vec<String> = ["ryeos", "init"].iter().map(|p| (*p).to_owned()).collect();
        add_flag(&mut argv, "--non-interactive", None);
        add_flag(&mut argv, "--source", Some(&source));
        add_flag(&mut argv, "--app-root", Some(&app));
        if replace_policy {
            // The replacement installs a named profile for the recorded host
            // class; both come from the identity the node recorded.
            let recorded = facts.recorded_substrate.as_ref().ok();
            match recorded
                .and_then(|r| r.node_profile.as_deref())
                .or(record_profile.as_deref())
            {
                Some(profile) => add_flag(&mut argv, "--node-profile", Some(profile)),
                None => {
                    init_missing.push("--node-profile".to_owned());
                    add_flag(&mut argv, "--node-profile", Some(MISSING));
                }
            }
            if let Some(class) = recorded.and_then(|r| r.host_class.as_deref()) {
                add_flag(&mut argv, "--host-class", Some(class));
            }
            add_flag(&mut argv, INIT_REPLACES_POLICY_FLAG, None);
            add_flag(
                &mut argv,
                "--confirm-node-policy-generation-replacement",
                None,
            );
            for section in &facts.section_choices.keep {
                argv.push("--keep-section".to_owned());
                argv.push(section.clone());
            }
            for section in &facts.section_choices.reset {
                argv.push("--reset-section".to_owned());
                argv.push(section.clone());
            }
        }
        if let (Some(additions), Some(given)) = (
            &facts.first_holder_additions,
            &facts.first_holder_scope_confirmation,
        ) && *given == additions.confirmation
        {
            add_flag(
                &mut argv,
                "--confirm-first-holder-scope-additions",
                Some(given),
            );
        }
        if replace_substrate && let Ok(new) = &facts.new_substrate_digest {
            add_flag(&mut argv, "--substrate-image-digest", Some(new));
            add_flag(
                &mut argv,
                "--substrate-protocol",
                Some(&ryeos_node::native_substrate::NATIVE_SUBSTRATE_PROTOCOL.to_string()),
            );
            add_flag(&mut argv, "--replace-substrate-identity", None);
            add_flag(&mut argv, "--confirm-substrate-identity-replacement", None);
        }
        // The bundles this init would newly install: the node's profile
        // selects them when init carries one, otherwise every bundle of the
        // tree that is not installed.
        if let Ok(drift) = &facts.bundle_drift {
            let selected: Vec<&String> = drift
                .source_only
                .iter()
                .filter(|name| match (&drift.profile_bundles, replace_policy) {
                    (Some(profile), true) => profile.contains(*name),
                    _ => true,
                })
                .collect();
            for name in &selected {
                if let Some((_, reason)) = drift
                    .source_only_unverified
                    .iter()
                    .find(|(unverified, _)| unverified == *name)
                {
                    findings.push(format!(
                        "new install {name}: the manifest does not verify under the node's trust ({reason})"
                    ));
                    blockers.push(Blocker {
                        kind: "upgrade_source_unverified",
                        detail: format!(
                            "the manifest of bundle `{name}` in {source} would be newly installed by the init and does not verify under this node's trust: {reason}"
                        ),
                    });
                }
            }
            if !selected.is_empty() {
                init_notes.push(format!(
                    "new installs: {}",
                    selected
                        .iter()
                        .map(|name| name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        if !replace_policy
            && (!facts.section_choices.keep.is_empty() || !facts.section_choices.reset.is_empty())
        {
            findings.push(
                "--keep-section and --reset-section are ignored: no policy generation replacement is planned"
                    .to_owned(),
            );
        }
        if replace_policy && !section_choices_needed.is_empty() {
            init_notes.push(format!(
                "a choice is required for each of these sections before the apply: {}; pass --keep-section <name> to carry the installed policy or --reset-section <name> to take the profile's",
                section_choices_needed.join(", ")
            ));
        }
        let mut init = step("init", "install the bundle tree", argv);
        init.missing = init_missing;
        init.notes = init_reasons;
        init.notes.extend(dedup(init_notes));
        work.push(init);
    }

    // Runtime store epoch.
    match (&facts.stored_epoch, facts.current_epoch) {
        (Err(reason), _) => {
            findings.push(format!("runtime epoch: unreadable ({reason})"));
            blockers.push(Blocker {
                kind: "runtime_epoch_unreadable",
                detail: format!("the runtime store's schema epoch could not be read: {reason}"),
            });
        }
        (Ok(None), current) => {
            findings.push(format!(
                "runtime epoch: no runtime store yet (current {current})"
            ));
        }
        (Ok(Some(stored)), current) if *stored == current => {
            findings.push(format!("runtime epoch: {stored} (current)"));
        }
        (Ok(Some(stored)), current) if *stored < current => {
            findings.push(format!("runtime epoch: stored {stored}, current {current}"));
            let command =
                ryeos_app::execution_history_reset::runtime_epoch_cutover_command(*stored, current);
            let mut argv: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
            add_flag(&mut argv, "--app-root", Some(&app));
            let mut reset = step(
                "epoch_reset",
                "reset execution history across the runtime schema cut",
                argv,
            );
            reset.notes.push(
                "this discards the node's execution history; nothing else is removed".to_owned(),
            );
            work.push(reset);
        }
        (Ok(Some(stored)), current) => {
            findings.push(format!("runtime epoch: stored {stored}, current {current}"));
            blockers.push(Blocker {
                kind: "runtime_epoch_downgrade",
                detail: format!(
                    "the runtime store is at schema epoch {stored}, newer than the {current} these binaries read; install binaries of at least that epoch (the store is never converted downward)"
                ),
            });
        }
    }

    // Stored record schemas: records no step rewrites, so each is a blocker
    // the operator cures by hand.
    match &facts.stored_records {
        Err(reason) => {
            findings.push(format!("stored records: unreadable ({reason})"));
            blockers.push(Blocker {
                kind: "stored_record_check_failed",
                detail: format!(
                    "a node-stored record could not be read well enough to tell its schema: {reason}"
                ),
            });
        }
        Ok(refused) if refused.is_empty() => {
            findings.push("stored records: current".to_owned());
        }
        Ok(refused) => {
            for record in refused {
                findings.push(format!("stored records: {}", record.describe()));
                blockers.push(Blocker {
                    kind: "stored_record_schema_refused",
                    detail: record.describe(),
                });
            }
        }
    }

    // Restart inhibition: only worth clearing when something else changes.
    if facts.restart_inhibited {
        findings.push("restart inhibition: recorded".to_owned());
        if !work.is_empty() {
            work.push(step(
                "allow_restart",
                "clear the restart inhibition",
                vec![
                    "ryeos".to_owned(),
                    "node".to_owned(),
                    "allow-restart".to_owned(),
                    "--app-root".to_owned(),
                    app.clone(),
                ],
            ));
        }
    }

    let mut steps = Vec::new();
    if !work.is_empty() {
        if facts.running {
            steps.push(step(
                "stop",
                "stop the node",
                vec![
                    "ryeos".to_owned(),
                    "stop".to_owned(),
                    "--app-root".to_owned(),
                    app.clone(),
                ],
            ));
        }
        steps.extend(work);
        for (kind, title, verb) in [
            ("doctor", "check the node", vec!["node", "doctor"]),
            ("start", "start the node", vec!["start"]),
        ] {
            let mut argv: Vec<String> = vec!["ryeos".to_owned()];
            argv.extend(verb.into_iter().map(str::to_owned));
            argv.push("--app-root".to_owned());
            argv.push(app.clone());
            steps.push(step(kind, title, argv));
        }
    }

    let mut apply_flags = Vec::new();
    if facts.source_explicit {
        apply_flags.push("--source".to_owned());
        apply_flags.push(source.clone());
    }
    for (flag, value) in [
        (
            "--node-memory-bytes",
            facts.host_flags.node_memory_bytes.map(|v| v.to_string()),
        ),
        (
            "--node-processes",
            facts.host_flags.node_processes.map(|v| v.to_string()),
        ),
        (
            "--controller-reserve-bytes",
            facts
                .host_flags
                .controller_reserve_bytes
                .map(|v| v.to_string()),
        ),
        (
            "--controller-oom-score-adj",
            facts
                .host_flags
                .controller_oom_score_adj
                .map(|v| v.to_string()),
        ),
    ] {
        if let Some(value) = value {
            apply_flags.push(flag.to_owned());
            apply_flags.push(value);
        }
    }

    for (flag, names) in [
        ("--keep-section", &facts.section_choices.keep),
        ("--reset-section", &facts.section_choices.reset),
    ] {
        for name in names {
            apply_flags.push(flag.to_owned());
            apply_flags.push(name.clone());
        }
    }

    let facts_json = json!({
        "source": source,
        "running": facts.running,
        "host_path": host_path,
        "host_values": host_values,
        "recorded_substrate_digest": facts.recorded_substrate.as_ref().ok().map(|r| r.image_digest.clone()),
        "new_substrate_digest": facts.new_substrate_digest.as_ref().ok(),
        "stored_epoch": facts.stored_epoch.as_ref().ok().cloned().flatten(),
        "current_epoch": facts.current_epoch,
        "stored_records": match &facts.stored_records {
            Ok(refused) => json!(refused),
            Err(error) => json!({ "unobserved": error }),
        },
        "bundle_identities": match &facts.bundle_drift {
            Ok(drift) => json!(
                drift
                    .identities
                    .iter()
                    .map(|identity| json!({
                        "name": identity.name,
                        "installed_digest": identity.installed_digest,
                        "source_digest": identity.source_digest,
                    }))
                    .collect::<Vec<_>>()
            ),
            Err(error) => json!({ "unobserved": error }),
        },
        "policy_generation": match &facts.policy_generation {
            Ok(digest) => json!(digest),
            Err(error) => json!({ "unobserved": error }),
        },
        "shipped_profile_digest": if replace_policy {
            match &facts.shipped_profile_digest {
                Ok(digest) => json!(digest),
                Err(error) => json!({ "unobserved": error }),
            }
        } else {
            serde_json::Value::Null
        },
    });

    Plan {
        app_root: facts.app_root.clone(),
        source: facts.source.clone(),
        findings,
        steps,
        blockers,
        facts: facts_json,
        apply_flags,
        section_choices_needed,
    }
}

fn dedup(lines: Vec<String>) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for line in lines {
        if !seen.contains(&line) {
            seen.push(line);
        }
    }
    seen
}

/// `sha256:<hex>` over the canonical JSON of the whole plan, so any change to a
/// step, a value or a detector fact changes it.
pub fn plan_digest(plan: &Plan) -> Result<String> {
    let value = serde_json::to_value(plan).context("serialize the upgrade plan")?;
    let canonical = lillux::canonical_json(&value).map_err(|error| anyhow::anyhow!("{error}"))?;
    Ok(format!(
        "sha256:{}",
        lillux::sha256_hex(canonical.as_bytes())
    ))
}

// ── Detectors ───────────────────────────────────────────────────────────

/// D1: whether a daemon is running. A node with no initialization is refused.
async fn detect_running(env: &ryeos_node::LocalLifecycleEnv) -> Result<bool> {
    match ryeos_node::status::status(env).await? {
        ryeos_node::LifecycleStatus::Stopped { .. } => Ok(false),
        ryeos_node::LifecycleStatus::NotInitialized { diagnostics } => Err(anyhow::Error::new(
            crate::error::CodedRefusal::new(
                "upgrade_node_not_initialized",
                format!(
                    "there is no initialized node at {} to upgrade: {}",
                    env.config().app_root.display(),
                    diagnostics.message
                ),
                "check that the app root names the node you mean (RYEOS_APP_ROOT or --app-root); \
                 a new node needs `ryeos init`, not an upgrade",
                None,
            )
            .expect("a fixed snake_case code"),
        )),
        _ => Ok(true),
    }
}

/// D2: the host association as this account can read it, and the host upgrade
/// journal. Reads only; a stale binding is recognized by its refusal and its
/// contents are never read.
fn detect_host(app_root: &Path) -> (HostBinding, JournalState) {
    match ryeos_node::supervision::InstalledService::discover_app_root(app_root) {
        Ok(None) => (HostBinding::Absent, JournalState::None),
        Ok(Some(service)) => {
            let limits = service.binding.runtime.node_resources;
            let values = HostValues {
                node_memory_bytes: Some(limits.maximum_memory_bytes),
                node_processes: Some(limits.maximum_processes),
                controller_reserve_bytes: Some(service.binding.controller_reserve_bytes),
                controller_oom_score_adj: Some(service.binding.controller_oom_score_adj),
            };
            let journal = match service.open_upgrade_phase() {
                Ok(None) => JournalState::None,
                Ok(Some(ryeos_node::supervision::UpgradePhase::RestoreReady)) => {
                    JournalState::RestoreReady
                }
                Ok(Some(ryeos_node::supervision::UpgradePhase::Installing)) => JournalState::Open {
                    phase: "installing".to_owned(),
                },
                Err(error) => JournalState::Unreadable {
                    reason: format!("{error:#}"),
                },
            };
            (HostBinding::Current { values }, journal)
        }
        Err(error) => {
            let stale = error.chain().any(|cause| {
                cause
                    .downcast_ref::<ryeos_node::supervision::HostServiceBindingStale>()
                    .is_some()
            });
            let binding = if stale {
                HostBinding::Stale
            } else {
                HostBinding::Unreadable {
                    reason: format!("{error:#}"),
                }
            };
            (binding, JournalState::None)
        }
    }
}

/// D3: the offline path the daemon takes at start to capture the installed
/// bundle generation.
/// The installed bundles whose commands no current admission record lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnadmittedBundles {
    /// The node's first holder holds what their commands need: the init
    /// admits them.
    pub admitted_by_init: Vec<String>,
    /// A command needs a capability the first holder lacks: no init admits
    /// them. Each is the bundle and the refusal naming the capability.
    pub not_named: Vec<ryeos_node_runtime::bundle_admission::BundleNotAdmitted>,
}

/// D9: the installed bundles whose commands no current admission record
/// lists, by the test an init applies before it admits one.
fn detect_unadmitted_bundles(app_root: &Path) -> Observed<UnadmittedBundles> {
    let read = || -> Result<UnadmittedBundles> {
        let (_, key) = ryeos_node_runtime::identity::node_identity_key(app_root)?;
        let node = ryeos_node_runtime::identity::NodeIdentity::load(
            &app_root
                .join(ryeos_engine::AI_DIR)
                .join("node/identity/private_key.pem"),
        )?;
        let policy =
            ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority::load_offline(
                app_root, &node,
            )?
            .runtime_policy();
        let holder_key = ryeos_node_runtime::bundle_admission::first_holder_key(app_root)?;
        let scan = ryeos_node_runtime::bundle_admission::scan_installed_bundles(
            app_root,
            &node,
            &key,
            &holder_key,
            &policy,
            &ryeos_node::init::installed_bundle_names(app_root)?,
        )?;
        Ok(UnadmittedBundles {
            admitted_by_init: scan.would_admit,
            not_named: scan.not_admitted,
        })
    };
    read().map_err(|error| format!("{error:#}"))
}

fn detect_bundles(app_root: &Path) -> Health {
    let capture = || -> Result<()> {
        let trust =
            ryeos_engine::trust::TrustStore::load_node_registry(app_root).map_err(|error| {
                anyhow::anyhow!("load node signer registry ({}): {error}", error.code())
            })?;
        let (records, _skipped) = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
            app_root,
            trust_store: &trust,
        }
        .load_bundle_section_reporting_skipped()
        .context("load bundle section from node config")?;
        ryeos_node_runtime::engine_init::VerifiedBundleGeneration::capture(records, &trust)
            .context("capture verified bundle generation")?;
        Ok(())
    };
    match capture() {
        Ok(()) => Health::Sound,
        Err(error) => Health::NeedsReplacement {
            reason: format!("{error:#}"),
        },
    }
}

/// D4: the signed policy generation, compiled as the daemon compiles it.
fn detect_policy(app_root: &Path) -> Health {
    match crate::node_descriptors::load_verified_policy_snapshot(app_root) {
        Ok(_) => Health::Sound,
        Err(error) => Health::NeedsReplacement {
            reason: format!("{error:#}"),
        },
    }
}

/// The bundles an init that carries the node's recorded profile installs: the
/// profile named by the recorded substrate identity, else by the profile
/// record. `None` when no profile is named or it cannot be read.
fn profile_bundle_selection(
    app_root: &Path,
    source: &Path,
    trust: &ryeos_engine::trust::TrustStore,
    substrate: &Observed<RecordedSubstrate>,
) -> Option<Vec<String>> {
    let recorded = substrate.as_ref().ok();
    let name = match recorded.and_then(|r| r.node_profile.clone()) {
        Some(name) => name,
        None => {
            ryeos_node::load_policy_profile_identity(app_root)
                .ok()
                .flatten()?
                .node_profile
        }
    };
    let host_class = recorded.and_then(|r| r.host_class.as_deref());
    ryeos_node::load_shipped_node_profile(app_root, source, &name, host_class, trust)
        .ok()
        .map(|profile| profile.bundles)
}

/// D3b: the installed bundles against the same-named bundles of the new
/// bundle tree. A shipped manifest is verified under the node's own trust by
/// the same path the node uses for a bundle source before it is compared; one
/// that does not verify is recorded and never compared.
fn detect_bundle_drift(
    app_root: &Path,
    source: &Path,
    substrate: &Observed<RecordedSubstrate>,
) -> Observed<BundleDrift> {
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .map_err(|error| format!("load node signer registry ({}): {error}", error.code()))?;
    let installed = ryeos_node::installed_bundle_names(app_root)
        .map_err(|error| format!("list the installed bundles: {error:#}"))?;
    let shipped = ryeos_node::discover_bundles(source)
        .map_err(|error| format!("list the bundles of {}: {error:#}", source.display()))?;
    let installed_root = app_root.join(ryeos_engine::AI_DIR).join("bundles");
    let mut drift = BundleDrift {
        profile_bundles: profile_bundle_selection(app_root, source, &trust, substrate),
        ..BundleDrift::default()
    };
    let mut identities: std::collections::BTreeMap<String, BundleIdentityFact> =
        std::collections::BTreeMap::new();
    for name in &installed {
        let installed_digest = ryeos_engine::plan_builder::verify_bundle_source_manifest_identity(
            &installed_root.join(name),
            name,
            &trust,
        )
        .ok()
        .map(|identity| identity.body_digest);
        identities.entry(name.clone()).or_default().installed_digest = installed_digest;
    }
    for (name, path) in &shipped {
        let verified =
            ryeos_engine::plan_builder::verify_bundle_source_manifest_identity(path, name, &trust);
        let entry = identities.entry(name.clone()).or_default();
        entry.source_digest = verified
            .as_ref()
            .ok()
            .map(|identity| identity.body_digest.clone());
        if !installed.contains(name) {
            drift.source_only.push(name.clone());
            if let Err(error) = verified {
                drift
                    .source_only_unverified
                    .push((name.clone(), error.to_string()));
            }
            continue;
        }
        let shipped_identity = match verified {
            Ok(identity) => identity,
            Err(error) => {
                drift.unverified.push((name.clone(), error.to_string()));
                continue;
            }
        };
        let installed_identity =
            match ryeos_engine::plan_builder::verify_bundle_source_manifest_identity(
                &installed_root.join(name),
                name,
                &trust,
            ) {
                Ok(identity) => identity,
                Err(_) => {
                    drift.installed_unreadable.push(name.clone());
                    continue;
                }
            };
        let versions = BundleVersions {
            name: name.clone(),
            installed: installed_identity.version.clone(),
            source: shipped_identity.version.clone(),
        };
        match relate_bundle(&installed_identity, &shipped_identity) {
            BundleRelation::Same => {}
            BundleRelation::Differs => drift.differing.push(versions),
            BundleRelation::Older => drift.older.push(versions),
        }
    }
    drift.installed_only = installed
        .iter()
        .filter(|name| {
            !shipped
                .iter()
                .any(|(shipped_name, _)| shipped_name == *name)
        })
        .cloned()
        .collect();
    drift.identities = identities
        .into_iter()
        .map(|(name, mut identity)| {
            identity.name = name;
            identity
        })
        .collect();
    Ok(drift)
}

/// A section body as compact canonical JSON, cut at [`SECTION_VALUE_LIMIT`]
/// characters with a trailing ellipsis.
fn compact_value(value: &serde_json::Value) -> String {
    let text = lillux::canonical_json(value).unwrap_or_else(|_| value.to_string());
    if text.chars().count() <= SECTION_VALUE_LIMIT {
        return text;
    }
    let mut cut: String = text.chars().take(SECTION_VALUE_LIMIT).collect();
    cut.push('…');
    cut
}

/// Notes for the sections a policy replacement changes, and the sections the
/// operator must still name to keep or reset.
fn section_notes_and_choices(
    facts: &Facts,
    operator_record: bool,
    own_sections: &[OwnSection],
    init_notes: &mut Vec<String>,
    section_choices_needed: &mut Vec<String>,
) {
    if !operator_record {
        init_notes.push(
            "this generation predates the record of operator-applied sections, so the replacement is refused until each differing section is named to keep or reset"
                .to_owned(),
        );
    }
    // Sections without a judge come first, then the ones judged wider,
    // then the rest, in the notes and in the list of choices needed.
    let mut ordered: Vec<&OwnSection> = own_sections.iter().collect();
    ordered.sort_by_key(|section| match section.judgement {
        Judgement::NotJudged => 0,
        Judgement::Wider => 1,
        Judgement::NotWider => 2,
    });
    if !ordered.is_empty() {
        let list = ordered
            .iter()
            .map(|section| {
                let how = match section.difference {
                    SectionDifference::NotInProfile => "not in the profile",
                    SectionDifference::DiffersFromProfile => "differs from the profile",
                    SectionDifference::NewInRelease => {
                        "new in this release, taken from the profile"
                    }
                };
                let who = match (section.difference, section.applied_by_operator) {
                    (SectionDifference::NewInRelease, _) => "",
                    (_, Some(true)) => "; applied by the operator",
                    (_, Some(false)) => "; retaken from the profile",
                    (_, None) => "; origin not recorded",
                };
                format!(
                    "{} ({how}{who}; {}; node value: {}; shipped value: {})",
                    section.name,
                    section.verdict_text(),
                    section.node_value,
                    section
                        .shipped_value
                        .as_deref()
                        .unwrap_or("none, the profile has no such section")
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        init_notes.push(format!(
            "policy sections of this node that differ from the shipped profile, sections without a judge first: {list}"
        ));
    }
    // A section new in this release is adopted from the profile, and the
    // acknowledgement is --reset-section; naming it to keep is refused
    // elsewhere because the node has nothing to keep.
    // Every changed section needs a choice unless it is judged not
    // wider: a carried one in the node-against-shipped direction, a
    // retaken one (including one the profile drops) in the
    // shipped-against-node direction. A generation with no operator
    // record also needs one for every section that differs from the
    // profile, as `ryeos init` requires.
    for section in ordered {
        let init_needs =
            !operator_record && section.difference == SectionDifference::DiffersFromProfile;
        let ruled = section.judgement != Judgement::NotWider;
        let decided = if section.difference == SectionDifference::NewInRelease {
            facts.section_choices.reset.contains(&section.name)
        } else {
            facts.section_choices.decided(&section.name)
        };
        if (init_needs || ruled) && !decided {
            section_choices_needed.push(section.name.clone());
        }
    }
}

/// A section type's verdict on a change from `base` to `candidate`, and
/// whether the verdict is only "could not be judged" because a body does not
/// read as the section. A type with no judge is not judged.
fn judge_change(
    name: &str,
    base: &serde_json::Value,
    candidate: &serde_json::Value,
) -> (Judgement, bool) {
    let Some(judge) = ryeos_node_runtime::node_policy::sections::section_judge(name) else {
        return (Judgement::NotJudged, false);
    };
    let unparsed = !(judge.parses)(base) || !(judge.parses)(candidate);
    if (judge.widens)(base, candidate) {
        (Judgement::Wider, unparsed)
    } else {
        (Judgement::NotWider, unparsed)
    }
}

/// The sections the replacement changes or adds: those of the node's
/// generation that the shipped profile does not carry as the node has them
/// (absent from the profile, or with other content), then those only the
/// shipped profile carries.
fn own_sections(
    installed: &std::collections::BTreeMap<String, serde_json::Value>,
    operator_applied: Option<&std::collections::BTreeSet<String>>,
    shipped: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Vec<OwnSection> {
    let held = installed.iter().filter_map(|(name, body)| {
        let applied_by_operator = operator_applied.map(|applied| applied.contains(name));
        let retaken = applied_by_operator == Some(false);
        let (difference, judgement, unparsed) = match shipped.get(name) {
            None => (SectionDifference::NotInProfile, Judgement::NotJudged, false),
            Some(profile_body) if profile_body != body => {
                // The judge takes (base, candidate) and says whether the
                // candidate grants more. A carried section keeps the node's
                // body and the profile is the base; a retaken section
                // changes from the node's body to the shipped one.
                let (judgement, unparsed) = if retaken {
                    judge_change(name, body, profile_body)
                } else {
                    judge_change(name, profile_body, body)
                };
                (SectionDifference::DiffersFromProfile, judgement, unparsed)
            }
            Some(_) => return None,
        };
        Some(OwnSection {
            name: name.clone(),
            difference,
            judgement,
            unparsed,
            node_value: compact_value(body),
            shipped_value: shipped.get(name).map(compact_value),
            node_body: body.clone(),
            shipped_body: shipped.get(name).cloned(),
            applied_by_operator,
        })
    });
    // A section only the shipped profile carries goes from absent to on; it
    // is judged against the section's grants-nothing body.
    let new = shipped
        .iter()
        .filter(|(name, _)| !installed.contains_key(*name))
        .map(|(name, body)| {
            let (judgement, unparsed) =
                match ryeos_node_runtime::node_policy::sections::section_judge(name) {
                    Some(judge) => judge_change(name, &(judge.grants_nothing)(), body),
                    None => (Judgement::NotJudged, false),
                };
            OwnSection {
                name: name.clone(),
                difference: SectionDifference::NewInRelease,
                judgement,
                unparsed,
                node_value: "absent".to_owned(),
                shipped_value: Some(compact_value(body)),
                node_body: serde_json::Value::Null,
                shipped_body: Some(body.clone()),
                applied_by_operator: None,
            }
        });
    held.chain(new).collect()
}

/// The node-signed record of the profile the policy generation was built
/// from: a bounded read and signature check of one small file, with no
/// comparison against the new bundle tree. `Ok(None)` is an absent record;
/// a record that cannot be trusted, or that names another profile than the
/// substrate identity does, is the `Invalid` drift.
fn read_profile_record(
    app_root: &Path,
    substrate: &Observed<RecordedSubstrate>,
) -> std::result::Result<Option<ryeos_node::PolicyProfileIdentity>, ProfileDrift> {
    let record = match ryeos_node::load_policy_profile_identity(app_root) {
        Ok(Some(record)) => record,
        Ok(None) => return Ok(None),
        Err(error) => {
            return Err(ProfileDrift::Invalid {
                reason: format!("{error:#}"),
            });
        }
    };
    if let Ok(recorded) = substrate
        && let Some(named) = &recorded.node_profile
        && *named != record.node_profile
    {
        return Err(ProfileDrift::Invalid {
            reason: format!(
                "the record names profile `{}` and the substrate identity names `{named}`",
                record.node_profile
            ),
        });
    }
    Ok(Some(record))
}

/// What a check that does not compare with the new bundle tree learns from the
/// profile record alone: nothing differs unless the record cannot be trusted.
fn detect_profile_record_only(
    app_root: &Path,
    substrate: &Observed<RecordedSubstrate>,
) -> ProfileDrift {
    match read_profile_record(app_root, substrate) {
        Ok(_) => ProfileDrift::Unchanged,
        Err(drift) => drift,
    }
}

/// The shipped profile a policy replacement would install, with the trust
/// that verified it: the profile the recorded substrate identity names, else
/// the profile record, for the recorded host class. `Ok(None)` when no profile
/// is named; an error when the named profile cannot be read or does not
/// verify under the node's trust.
fn load_named_shipped_profile(
    app_root: &Path,
    source: &Path,
    substrate: &Observed<RecordedSubstrate>,
) -> NamedShippedProfile {
    let recorded = substrate.as_ref().ok();
    let name = match recorded.and_then(|r| r.node_profile.clone()) {
        Some(name) => name,
        None => match ryeos_node::load_policy_profile_identity(app_root) {
            Ok(Some(record)) => record.node_profile,
            _ => return Ok(None),
        },
    };
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .map_err(|error| format!("load node signer registry ({}): {error}", error.code()))?;
    let host_class = recorded.and_then(|r| r.host_class.as_deref());
    ryeos_node::load_shipped_node_profile(app_root, source, &name, host_class, &trust)
        .map(|profile| Some((profile, trust)))
        .map_err(|error| format!("the shipped profile `{name}`: {error:#}"))
}

/// The named shipped profile with the trust that verified it, as one read.
type NamedShippedProfile = Observed<
    Option<(
        ryeos_node::ShippedNodeProfile,
        ryeos_engine::trust::TrustStore,
    )>,
>;

/// The digest of the shipped profile a policy replacement would install,
/// from the one read of the named profile.
fn shipped_profile_digest_of(profile: &NamedShippedProfile) -> Observed<Option<String>> {
    match profile {
        Ok(loaded) => Ok(loaded.as_ref().map(|(profile, _)| profile.digest.clone())),
        Err(reason) => Err(reason.clone()),
    }
}

/// The node's policy sections set against the shipped profile a replacement
/// would install, from the one read of the named profile. The installed
/// generation is read meaning-blind, as a policy replacement reads it: a
/// generation that no longer loads under this release's schemas is still
/// listed, because the replacement carries or retakes each of its sections.
fn policy_sections_of(app_root: &Path, profile: &NamedShippedProfile) -> Observed<PolicySections> {
    let Some((shipped, trust)) = profile.as_ref().map_err(Clone::clone)? else {
        return Ok(PolicySections::NoProfile);
    };
    Ok(
        match ryeos_node_runtime::node_policy::generation::read_installed_policy_bodies(
            app_root, trust,
        ) {
            Ok(Some(installed)) => PolicySections::Listed {
                operator_record: installed.operator_sections.is_some(),
                own_sections: own_sections(
                    &installed.policies,
                    installed.operator_sections.as_ref(),
                    &shipped.policies,
                ),
            },
            // A node with no generation has no sections of its own.
            Ok(None) => PolicySections::Listed {
                operator_record: true,
                own_sections: Vec::new(),
            },
            Err(error) => PolicySections::GenerationUnreadable {
                reason: format!("{error:#}"),
            },
        },
    )
}

/// The operator-applied sections an upgrade's policy replacement resets to
/// the shipped value, as the not-re-applied record names them.
///
/// A replacement carries every operator-applied section by default, so a
/// section ends at the shipped value only when `--reset-section` names it.
/// A section named in `--keep-section` keeps the operator's value, and a
/// section whose origin is not recorded or that the profile already carries
/// as the node has it is not the operator's change to lose.
fn not_reapplied_entries(
    own_sections: &[OwnSection],
    choices: &SectionChoices,
) -> Result<Vec<ryeos_node::unreapplied_sections::NotReappliedSection>> {
    use ryeos_node::unreapplied_sections::{NotReappliedSection, section_value_digest};
    own_sections
        .iter()
        .filter(|section| {
            section.applied_by_operator == Some(true)
                && section.difference != SectionDifference::NewInRelease
                && choices.reset.contains(&section.name)
                && !choices.keep.contains(&section.name)
        })
        .map(|section| {
            Ok(NotReappliedSection {
                section: section.name.clone(),
                operator_digest: section_value_digest(&section.node_body)?,
                shipped_digest: section
                    .shipped_body
                    .as_ref()
                    .map(section_value_digest)
                    .transpose()?,
            })
        })
        .collect()
}

/// Write the not-re-applied record for the plan's policy replacement, under
/// the node's state lock, before the init that replaces the generation runs.
/// Written first, a crash during the init leaves a record that the doctor row
/// clears by itself (the generation still holds the operator's section), never
/// a replacement the record does not name.
fn record_not_reapplied_sections(facts: &Facts) -> Result<()> {
    let Ok(PolicySections::Listed { own_sections, .. }) = &facts.policy_sections else {
        return Ok(());
    };
    let entries = not_reapplied_entries(own_sections, &facts.section_choices)?;
    write_not_reapplied(&facts.app_root, entries)
}

/// Record the operator sections `ryeos node reset policy-generation` takes
/// from the new profile, as the upgrade apply does: each operator-applied
/// section named in `--reset-section` and not in `--keep-section`, with the
/// digest of the operator's value and of the profile's. Read before the
/// reset operation, from the generation it replaces, and written only after
/// the node has judged and applied the reset: a reset it refuses changes no
/// node file.
pub(crate) fn not_reapplied_for_reset(
    app_root: &Path,
    source: &Path,
    node_profile: &str,
    host_class: &str,
    keep: &[String],
    reset: &[String],
) -> Result<Vec<ryeos_node::unreapplied_sections::NotReappliedSection>> {
    let choices = SectionChoices {
        keep: keep.iter().cloned().collect(),
        reset: reset.iter().cloned().collect(),
    };
    if choices.reset.is_empty() {
        return Ok(Vec::new());
    }
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .context("load the node signer registry")?;
    let shipped = ryeos_node::load_shipped_node_profile(
        app_root,
        source,
        node_profile,
        Some(host_class),
        &trust,
    )
    .with_context(|| format!("read the shipped profile `{node_profile}`"))?;
    let Some(installed) =
        ryeos_node_runtime::node_policy::generation::read_installed_policy_bodies(app_root, &trust)
            .context("read the installed policy generation")?
    else {
        return Ok(Vec::new());
    };
    let own = own_sections(
        &installed.policies,
        installed.operator_sections.as_ref(),
        &shipped.policies,
    );
    not_reapplied_entries(&own, &choices)
}

/// Write recorded sections under the node's state lock.
pub(crate) fn write_not_reapplied(
    app_root: &Path,
    entries: Vec<ryeos_node::unreapplied_sections::NotReappliedSection>,
) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let state_lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(app_root),
    )
    .context(
        "recording the operator sections the replacement resets requires the daemon to be stopped",
    )?;
    write_not_reapplied_locked(app_root, &state_lock, entries)
}

/// Write recorded sections by a caller that already holds the node's state
/// lock; the guard is the proof, checked to be this node's, and the lock is
/// not taken again.
pub(crate) fn write_not_reapplied_locked(
    app_root: &Path,
    state_lock: &ryeos_node_runtime::state_lock::StateLock,
    entries: Vec<ryeos_node::unreapplied_sections::NotReappliedSection>,
) -> Result<()> {
    state_lock.ensure_protects_app_root(app_root)?;
    if entries.is_empty() {
        return Ok(());
    }
    let node_key = ryeos_node::unreapplied_sections::load_node_signing_key(app_root)?;
    ryeos_node::unreapplied_sections::record_not_reapplied(app_root, &node_key, entries)
}

/// The section bodies the not-re-applied record is judged against: the
/// shipped profile the node's recorded substrate names (read and verified as
/// an upgrade reads it), the node's installed generation, and which of its
/// sections an operator applied.
pub(crate) struct SectionBodies {
    pub shipped: std::collections::BTreeMap<String, serde_json::Value>,
    pub installed: std::collections::BTreeMap<String, serde_json::Value>,
    pub operator_sections: Option<BTreeSet<String>>,
}

/// Read the shipped profile's section values and the installed generation's,
/// from `source`, else the bundle tree beside the running binary.
pub(crate) fn current_section_bodies(
    app_root: &Path,
    source: Option<PathBuf>,
) -> Result<SectionBodies> {
    let source = crate::lifecycle_commands::resolve_bundle_source(source)?;
    let substrate = detect_recorded_substrate(app_root);
    let (profile, trust) = load_named_shipped_profile(app_root, &source, &substrate)
        .map_err(anyhow::Error::msg)?
        .context("the node records no shipped profile to compare its sections with")?;
    let installed =
        ryeos_node_runtime::node_policy::generation::read_installed_policy_bodies(app_root, &trust)
            .context("read the installed policy generation")?;
    let (installed, operator_sections) = match installed {
        Some(bodies) => (bodies.policies, bodies.operator_sections),
        None => (Default::default(), None),
    };
    Ok(SectionBodies {
        shipped: profile.policies,
        installed,
        operator_sections,
    })
}

/// The policy sections the node checks against its kinds at start.
const KIND_CHECKED_SECTIONS: [&str; 2] = ["launch_trust", "host_access"];

/// The error the start-time kind check gives for `body` as the section
/// `name`, or `None` when the body fits `kinds`. A body that does not read
/// as the section is also unfit, since the node would refuse it.
fn unfit_for_kinds(
    name: &str,
    body: &serde_json::Value,
    kinds: &ryeos_engine::kind_registry::KindRegistry,
) -> Option<String> {
    use ryeos_node_runtime::node_policy::sections::{host_access, launch_trust};
    let result = match name {
        "launch_trust" => {
            serde_json::from_value::<launch_trust::NodeLaunchTrustPolicy>(body.clone())
                .map_err(anyhow::Error::from)
                .and_then(|policy| policy.check_against_kinds(kinds))
        }
        "host_access" => serde_json::from_value::<host_access::NodeHostAccessPolicy>(body.clone())
            .map_err(anyhow::Error::from)
            .and_then(|policy| policy.check_against_kinds(kinds)),
        _ => return None,
    };
    result.err().map(|error| format!("{error:#}"))
}

/// Each of `bodies` (a kind-checked section name and its body) checked as
/// the node checks it at start, against the kinds the bundles at
/// `bundle_roots` provide: the section name and the check's error for each
/// body that fails. An error means those kinds could not be read.
fn kind_check_of(
    bundle_roots: &[PathBuf],
    trust: &ryeos_engine::trust::TrustStore,
    bodies: &[(&str, &serde_json::Value)],
) -> Observed<Vec<(String, String)>> {
    let kind_dirs: Vec<PathBuf> = bundle_roots
        .iter()
        .map(|root| {
            root.join(ryeos_engine::AI_DIR)
                .join(ryeos_engine::KIND_SCHEMAS_DIR)
        })
        .filter(|dir| dir.is_dir())
        .collect();
    let kinds = ryeos_engine::kind_registry::KindRegistry::load_base(&kind_dirs, trust)
        .map_err(|error| format!("load the kind schemas of the bundle set: {error}"))?;
    Ok(bodies
        .iter()
        .filter_map(|(name, body)| {
            unfit_for_kinds(name, body, &kinds).map(|error| ((*name).to_owned(), error))
        })
        .collect())
}

/// The kind-checked sections of the policy a replacement would leave, each
/// checked against the kinds of the bundles the replacement's init installs.
/// A replacement init names a profile, which selects exactly the profile's
/// bundles from the tree and removes every other installed bundle, so those
/// are the only roots. A section the operator resets, retakes from the
/// profile, or that is new in the release is the shipped body; one the
/// operator keeps, or carries, is the node's own.
fn policy_kind_check_of(
    app_root: &Path,
    source: &Path,
    profile: &NamedShippedProfile,
    choices: &SectionChoices,
) -> Observed<Vec<(String, String)>> {
    let Some((shipped, trust)) = profile.as_ref().map_err(Clone::clone)? else {
        return Ok(Vec::new());
    };
    let installed = match ryeos_node_runtime::node_policy::generation::read_installed_policy_bodies(
        app_root, trust,
    ) {
        Ok(Some(installed)) => Some(installed),
        // An unreadable generation is reported by the section listing.
        Ok(None) | Err(_) => None,
    };
    let roots: Vec<PathBuf> = ryeos_node::discover_bundles(source)
        .map_err(|error| format!("list the bundles of {}: {error:#}", source.display()))?
        .into_iter()
        .filter(|(name, _)| shipped.bundles.contains(name))
        .map(|(_, path)| path)
        .collect();
    let held = installed
        .as_ref()
        .map(|installed| (&installed.policies, installed.operator_sections.as_ref()));
    let mut bodies: Vec<(&str, &serde_json::Value)> = Vec::new();
    for name in KIND_CHECKED_SECTIONS {
        let node_body = held.and_then(|(policies, _)| policies.get(name));
        let shipped_body = shipped.policies.get(name);
        let retaken =
            held.is_some_and(|(_, applied)| applied.is_some_and(|applied| !applied.contains(name)));
        let adopted = choices.reset.contains(name)
            || (!choices.keep.contains(name) && retaken)
            || node_body.is_none();
        let body = if adopted {
            shipped_body.or(node_body)
        } else {
            node_body
        };
        if let Some(body) = body {
            bodies.push((name, body));
        }
    }
    kind_check_of(&roots, trust, &bodies)
}

/// The bundle roots the node holds after an init that names no profile: every
/// bundle of the tree (each is installed or replaced from the tree's copy),
/// and every installed bundle the tree does not carry, which such an init
/// leaves in place, from the node's installed copy.
fn bundles_only_roots(app_root: &Path, source: &Path) -> Observed<Vec<PathBuf>> {
    let installed = ryeos_node::installed_bundle_names(app_root)
        .map_err(|error| format!("list the installed bundles: {error:#}"))?;
    let installed_root = app_root.join(ryeos_engine::AI_DIR).join("bundles");
    let mut roots: std::collections::BTreeMap<String, PathBuf> = installed
        .into_iter()
        .map(|name| {
            let root = installed_root.join(&name);
            (name, root)
        })
        .collect();
    for (name, path) in ryeos_node::discover_bundles(source)
        .map_err(|error| format!("list the bundles of {}: {error:#}", source.display()))?
    {
        roots.insert(name, path);
    }
    Ok(roots.into_values().collect())
}

/// The kind-checked sections of the node's current policy generation, each
/// checked against the kinds of the bundle set an init without a profile
/// leaves installed (see [`bundles_only_roots`]). The generation is read
/// meaning-blind, as a replacement reads it.
fn bundles_kind_check_of(app_root: &Path, source: &Path) -> Observed<Vec<(String, String)>> {
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .map_err(|error| format!("load node signer registry ({}): {error}", error.code()))?;
    let installed = match ryeos_node_runtime::node_policy::generation::read_installed_policy_bodies(
        app_root, &trust,
    ) {
        Ok(Some(installed)) => installed,
        // No generation, or one that does not read, has nothing to check
        // here; the policy health fact reports it.
        Ok(None) | Err(_) => return Ok(Vec::new()),
    };
    let bodies: Vec<(&str, &serde_json::Value)> = KIND_CHECKED_SECTIONS
        .into_iter()
        .filter_map(|name| installed.policies.get(name).map(|body| (name, body)))
        .collect();
    kind_check_of(&bundles_only_roots(app_root, source)?, &trust, &bodies)
}

/// D4b: the record of the profile the policy generation was built from,
/// against the profile the new bundle tree ships under the same name. An
/// absent record alone leaves the check not done; a record that is present
/// and cannot be trusted, or whose trust registry cannot be loaded, is a
/// failed check, and a shipped profile that cannot be read or verified is an unverified source.
fn detect_profile_drift(
    app_root: &Path,
    source: &Path,
    substrate: &Observed<RecordedSubstrate>,
) -> ProfileDrift {
    let record = match read_profile_record(app_root, substrate) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return ProfileDrift::NotChecked {
                reason: "profile digest not recorded".to_owned(),
            };
        }
        Err(drift) => return drift,
    };
    let trust = match ryeos_engine::trust::TrustStore::load_node_registry(app_root) {
        Ok(trust) => trust,
        Err(error) => {
            return ProfileDrift::Unverifiable {
                reason: format!("load node signer registry ({}): {error}", error.code()),
            };
        }
    };
    let host_class = substrate
        .as_ref()
        .ok()
        .and_then(|recorded| recorded.host_class.as_deref());
    let shipped = match ryeos_node::load_shipped_node_profile(
        app_root,
        source,
        &record.node_profile,
        host_class,
        &trust,
    ) {
        Ok(shipped) => shipped,
        Err(error) => {
            return ProfileDrift::SourceUnverified {
                reason: format!(
                    "the shipped profile `{}` could not be read or verified: {error:#}",
                    record.node_profile
                ),
            };
        }
    };
    if shipped.digest == record.profile_digest {
        return ProfileDrift::Unchanged;
    }
    ProfileDrift::Changed {
        node_profile: record.node_profile,
        recorded_digest: record.profile_digest,
        shipped_digest: shipped.digest,
    }
}

/// The drift detectors' result for a check that does not run them: nothing
/// differs and nothing is unverified. A profile record that cannot be trusted
/// stays a failed check, since reading it needs no comparison.
fn neutralise_drift(facts: &mut Facts) {
    facts.bundle_drift = Ok(BundleDrift::default());
    facts.policy_sections = Ok(PolicySections::NoProfile);
    facts.policy_kind_check = Ok(Vec::new());
    facts.bundles_kind_check = Ok(Vec::new());
    if !matches!(facts.profile_drift, ProfileDrift::Invalid { .. }) {
        facts.profile_drift = ProfileDrift::Unchanged;
    }
}

/// The content digest of the node's current signed policy generation, read
/// whether or not the drift detectors run, so the plan names the generation
/// the node holds now.
fn detect_policy_generation(app_root: &Path) -> Observed<Option<String>> {
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .map_err(|error| format!("load node signer registry ({}): {error}", error.code()))?;
    ryeos_node_runtime::node_policy::generation::load_optional_policy_generation(
        app_root,
        &trust,
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
    )
    .map(|generation| generation.map(|generation| generation.digest().to_owned()))
    .map_err(|error| format!("{error:#}"))
}

/// D5: the recorded substrate identity.
fn detect_recorded_substrate(app_root: &Path) -> Observed<RecordedSubstrate> {
    ryeos_node::load_recorded_substrate_identity(app_root)
        .map(|identity| RecordedSubstrate {
            image_digest: identity.image_digest,
            protocol: identity.protocol,
            node_profile: identity.node_profile,
            host_class: identity.host_class,
        })
        .map_err(|error| format!("{error:#}"))
}

/// D5: the identity digest of the native binaries beside the running `ryeos`;
/// when that directory holds no `ryeosd`, the `<prefix>/bin` of the install a
/// `<prefix>/share/ryeos` source belongs to.
fn detect_new_substrate(source: &Path) -> Observed<String> {
    let running = std::env::current_exe()
        .map_err(|error| format!("locate the running ryeos binary: {error}"))?;
    let running_dir = running
        .parent()
        .ok_or_else(|| format!("running binary {} has no directory", running.display()))?
        .to_path_buf();
    let bin_dir = if running_dir.join("ryeosd").exists() {
        running_dir
    } else {
        let prefix = source
            .parent()
            .filter(|_| source.file_name().is_some_and(|name| name == "ryeos"))
            .and_then(Path::parent)
            .ok_or_else(|| {
                format!(
                    "{} holds no ryeosd and the bundle source {} is not a <prefix>/share/ryeos tree",
                    running_dir.display(),
                    source.display()
                )
            })?;
        prefix.join("bin")
    };
    ryeos_node::native_substrate::native_substrate_image_digest(&bin_dir)
        .map_err(|error| format!("{error:#}"))
}

/// D6: the runtime store's stored epoch, from the store path the daemon
/// resolves for this app root.
fn detect_stored_epoch(app_root: &Path) -> Observed<Option<u32>> {
    let config =
        ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
            app_root: Some(app_root.to_path_buf()),
            ..Default::default()
        })
        .map_err(|error| format!("{error:#}"))?;
    ryeos_app::runtime_db::stored_runtime_operator_schema_epoch(&config.db_path)
        .map_err(|error| format!("{error:#}"))
}

/// D6: a restart-inhibition record is present; one that cannot be read counts,
/// because `allow-restart` removes it.
fn detect_restart_inhibited(app_root: &Path) -> bool {
    let state = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).state();
    !matches!(
        ryeos_node::lifecycle_marker::read_restart_inhibition(&state),
        Ok(None)
    )
}

/// What a principal record with no signed inception is reported as found.
const PRINCIPAL_RECORD_NO_INCEPTION: &str = "no signed inception";

/// The shape this build reads: events of the current schema after a signed
/// inception of the current schema.
fn principal_record_expected() -> String {
    format!(
        "{} with a signed {} inception",
        ryeos_engine::trust::PRINCIPAL_EVENT_SCHEMA,
        ryeos_engine::trust::PRINCIPAL_RECORD_INCEPTION_SCHEMA
    )
}

const PRINCIPAL_RECORD_CURE_PINS: &str = "stop the node, move the principals directory aside, start the node, re-issue each principal record with this release and pin it again with `ryeos trust principal pin`, passing the head as `sha256:<hex>`";

/// D8: node-stored records whose schema this build refuses. Each reader peeks
/// only the schema identity of what it reads, never the document as content,
/// and reads no more than the store's own bounds allow without following a
/// link. An absent store has no finding; a record whose schema cannot be told
/// is an unobserved check. The readers are the principal-pin store (1 to 3),
/// the calibration platform evidence (4), the accounting ledger's header (5),
/// the operator-authored provider configs' tariff and charge-cap documents
/// (6), the files left in the removed key links directory (7), the
/// registry pin records' node fingerprints (8), the stored remote pins'
/// vault fingerprints (10), and, in `node_upgrade_grants`, the grant files
/// (11) and the unclaimed admission tokens (12).
fn detect_stored_records(app_root: &Path) -> Observed<Vec<StoredRecordFinding>> {
    let mut found = detect_principal_store(app_root)?;
    found.extend(detect_calibration_evidence(app_root)?);
    found.extend(detect_accounting_ledger(app_root)?);
    found.extend(detect_provider_config_spend_schemas(app_root)?);
    found.extend(detect_retired_key_links(app_root)?);
    found.extend(detect_renamed_node_hooks(app_root)?);
    found.extend(detect_registry_pin_fingerprints(app_root)?);
    found.extend(remote_pins::detect_remote_pins(app_root)?);
    found.extend(crate::node_upgrade_grants::detect_stale_grants(app_root)?);
    found.extend(crate::node_upgrade_grants::detect_stale_admission_tokens(
        app_root,
    )?);
    Ok(found)
}

/// The node's own hook source at the node hook layer's earlier item path.
/// Nothing in the plan renames it (the owner signs it again), so it is a
/// finding the owner cures by hand, with the text doctor and the launch
/// refusal give.
fn detect_renamed_node_hooks(app_root: &Path) -> Observed<Vec<StoredRecordFinding>> {
    let file = ryeos_engine::hooks::renamed_node_hooks_file(app_root);
    match std::fs::symlink_metadata(&file) {
        Ok(_) => Ok(vec![StoredRecordFinding {
            record_kind: "node hook source",
            file: file.display().to_string(),
            found: "config:ryeos-runtime/hooks/operator".to_owned(),
            expected: "config:ryeos-runtime/hooks/node".to_owned(),
            cure: ryeos_engine::hooks::hook_layer_renamed_cure(
                Some(app_root),
                file.with_file_name("node.yaml").exists(),
            ),
        }]),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(format!("{}: {error}", file.display())),
    }
}

/// Reader 7: every file left in `<app>/.ryeos/node/trust/links/`. Key links
/// are removed and no schema of them is read any more, so each file there,
/// a link, a withdrawal or one that cannot be read, is a finding: daemon
/// start refuses `key_links_retired` while any remain. The engine's own
/// display reader walks the directory with the trust store's bounds and
/// verifies nothing; a directory too large to read is an unobserved check.
fn detect_retired_key_links(app_root: &Path) -> Observed<Vec<StoredRecordFinding>> {
    let directory = ryeos_engine::trust::retired_key_links_dir(app_root);
    let links = ryeos_engine::trust::retired_key_links(app_root)
        .map_err(|error| format!("{}: {error}", directory.display()))?;
    // The same cure daemon start and doctor give, with the daemon's code so
    // the operator can find the doctor row that lists every file.
    let cure = format!(
        "{} ({} in `ryeos node doctor` lists every file)",
        ryeos_engine::trust::key_links_retired_cure(app_root),
        ryeos_engine::trust::KEY_LINKS_RETIRED,
    );
    use ryeos_engine::trust::RetiredKeyLinkFile;
    Ok(links
        .iter()
        .map(|link| StoredRecordFinding {
            record_kind: "key link",
            file: directory.join(&link.path).display().to_string(),
            found: match &link.file {
                RetiredKeyLinkFile::Link {
                    key,
                    principal,
                    not_after,
                } => format!(
                    "the removed ryeos/key-link/v1 (key {key} joined to {principal}, until {not_after})"
                ),
                RetiredKeyLinkFile::Tombstone { link_id, .. } => {
                    format!("the removed ryeos/key-link/v1 withdrawal (link {link_id})")
                }
                RetiredKeyLinkFile::Unreadable { reason } => {
                    format!("an unreadable removed key link file ({reason})")
                }
            },
            expected: "no key link records (key links are removed)".to_owned(),
            cure: cure.clone(),
        })
        .collect())
}

/// Parse one stored document far enough to read its fields: a node-signed
/// document has its signature line removed first, and nothing is verified.
fn peek_document(bytes: &[u8]) -> std::result::Result<serde_json::Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "is not UTF-8".to_owned())?;
    let body = lillux::signature::strip_signature_lines_with_envelope(text, "#", None);
    serde_json::from_str(&body).map_err(|error| format!("is not JSON ({error})"))
}

/// Reader 1: a pin's `schema`. `Ok(Some(found))` is a refused schema.
///
/// Mirrors the pin branch of `read_raw` in `principal_pin.rs`: the pin body
/// is parsed into a struct whose `schema` text is required, so a missing or
/// non-text `schema` is refused as a malformed pin before any schema check
/// (damaged here); a present `schema` other than the current one is refused
/// (`principal_pin_schema_retired` for the first, `principal_pin_invalid`
/// for any other), a finding here.
fn peek_pin_schema(document: &serde_json::Value) -> std::result::Result<Option<String>, String> {
    let found = document
        .get("schema")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "has no `schema` text".to_owned())?;
    Ok((found != ryeos_engine::trust::PRINCIPAL_PIN_SCHEMA).then(|| found.to_owned()))
}

/// Reader 2: a tombstone's store version.
///
/// Mirrors the tombstone branch of `read_raw` in `principal_pin.rs`: the
/// tombstone is parsed into a struct whose `schema_version` is a required
/// `u32`, so a missing or non-`u32` version is refused as a malformed
/// tombstone (damaged here); version 1 is `principal_pin_schema_retired` and
/// any other version but the current one is `principal_pin_invalid`, both
/// findings here.
fn peek_store_version(document: &serde_json::Value) -> std::result::Result<Option<String>, String> {
    let found = document
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        .and_then(|version| u32::try_from(version).ok())
        .ok_or_else(|| "has no `schema_version` number".to_owned())?;
    Ok(
        (found != (ryeos_engine::trust::PRINCIPAL_PIN_STORE_SCHEMA_VERSION))
            .then(|| found.to_string()),
    )
}

/// Reader 3: a principal record's signed inception, then the `schema` of each
/// event; the first refused one is reported.
///
/// Mirrors `PrincipalRecord::verify` (its inception check, then its event
/// shape check) in `principal_record.rs`, after the record file is parsed as a
/// `PrincipalRecord` in `read_raw` of `principal_pin.rs`: a record with no
/// `inception` parses and is `principal_record_inception_missing`, and an
/// inception whose body `schema` is another text is
/// `principal_record_inception_malformed`, both findings here; an inception
/// or event body whose `schema` is missing or not text is a record that does
/// not parse, refused as malformed before the schema is looked at (damaged
/// here); a present event `schema` of `ryeos/principal-event/v1` is
/// `principal_record_schema_retired` and any other unknown one is
/// `principal_record_malformed`, both findings here.
fn peek_record_schema(document: &serde_json::Value) -> std::result::Result<Option<String>, String> {
    let events = document
        .get("events")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "has no `events` list".to_owned())?;
    let mut refused = match document.get("inception") {
        None => Some(PRINCIPAL_RECORD_NO_INCEPTION.to_owned()),
        Some(inception) => {
            let found = inception
                .get("body")
                .and_then(|body| body.get("schema"))
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "has an inception with no `body.schema` text".to_owned())?;
            (found != ryeos_engine::trust::PRINCIPAL_RECORD_INCEPTION_SCHEMA)
                .then(|| format!("inception {found}"))
        }
    };
    for event in events {
        let found = event
            .get("body")
            .and_then(|body| body.get("schema"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "has an event with no `body.schema` text".to_owned())?;
        if found != ryeos_engine::trust::PRINCIPAL_EVENT_SCHEMA && refused.is_none() {
            refused = Some(found.to_owned());
        }
    }
    Ok(refused)
}

/// Readers 1 to 3 over `<app>/.ryeos/node/trust/principals/`: the store's own
/// path and bounds (document count, document size, aggregate size, traversal
/// entries), walked with the no-follow bounded walk.
fn detect_principal_store(app_root: &Path) -> Observed<Vec<StoredRecordFinding>> {
    use ryeos_engine::trust::{
        MAX_TRUST_DIRECTORY_BYTES, MAX_TRUST_DOCUMENT_BYTES, MAX_TRUST_DOCUMENTS,
        MAX_TRUST_TRAVERSAL_ENTRIES, PRINCIPAL_PIN_REVOKED_DIR, PRINCIPAL_PIN_SCHEMA,
        PRINCIPAL_PIN_STORE_SCHEMA_VERSION,
    };
    let root = ryeos_engine::trust::principal_pins_dir(app_root);
    let cure = format!(
        "{PRINCIPAL_RECORD_CURE_PINS} (directory {})",
        root.display()
    );
    let mut found = Vec::new();
    let mut documents = 0_usize;
    let mut total = 0_u64;
    lillux::visit_regular_files_no_follow_bounded(
        &root,
        lillux::DirectoryTraversalBudget::new(MAX_TRUST_TRAVERSAL_ENTRIES, 1),
        |_, _| Ok(false),
        |relative, file| {
            let name = relative
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .unwrap_or_default();
            let top_level = relative.components().count() == 1;
            let tombstone = !top_level
                && relative
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(std::ffi::OsStr::to_str)
                    == Some(PRINCIPAL_PIN_REVOKED_DIR)
                && name.ends_with(".json");
            let record = top_level && name.ends_with(".record.json");
            let pin = top_level && name.ends_with(".pin.json");
            if !(tombstone || record || pin) {
                return Ok(());
            }
            documents += 1;
            if documents > MAX_TRUST_DOCUMENTS {
                anyhow::bail!("the principal-pin store exceeds {MAX_TRUST_DOCUMENTS} documents");
            }
            let bytes = lillux::read_open_regular_file_bounded(file, MAX_TRUST_DOCUMENT_BYTES)?;
            total = total.saturating_add(bytes.len() as u64);
            if total > MAX_TRUST_DIRECTORY_BYTES {
                anyhow::bail!(
                    "the principal-pin store exceeds {MAX_TRUST_DIRECTORY_BYTES} aggregate bytes"
                );
            }
            let path = root.join(relative);
            let peeked = peek_document(&bytes)
                .map_err(|reason| anyhow::anyhow!("{} {reason}", path.display()))?;
            let (record_kind, refused, expected) = if tombstone {
                (
                    "principal-pin store",
                    peek_store_version(&peeked),
                    PRINCIPAL_PIN_STORE_SCHEMA_VERSION.to_string(),
                )
            } else if pin {
                (
                    "principal pin",
                    peek_pin_schema(&peeked),
                    PRINCIPAL_PIN_SCHEMA.to_owned(),
                )
            } else {
                (
                    "principal record",
                    peek_record_schema(&peeked),
                    principal_record_expected(),
                )
            };
            let refused =
                refused.map_err(|reason| anyhow::anyhow!("{} {reason}", path.display()))?;
            if let Some(found_schema) = refused {
                found.push(StoredRecordFinding {
                    record_kind,
                    file: path.display().to_string(),
                    found: found_schema,
                    expected,
                    cure: cure.clone(),
                });
            }
            Ok(())
        },
    )
    .map_err(|error| format!("{}: {error:#}", root.display()))?;
    found.sort_by(|a, b| a.file.cmp(&b.file));
    Ok(found)
}

/// Reader 4 over the `bundle_publication` policy section body. It mirrors
/// `platform_target_from_evidence` in `bundle_release.rs`: the evidence must
/// be an object, and a `schema` or `schema_version` that is missing or of the
/// wrong type reads as absent and is refused like any other mismatch (a
/// finding here). The catalog, environment, platform and evidence members are
/// required fields of the typed section, so a section without them does not
/// load (damaged here). Reads: the platform
/// qualification evidence each catalog's calibration retains. `file` names
/// the section file for the finding.
fn platform_evidence_findings(
    file: &Path,
    section: &serde_json::Value,
) -> Observed<Vec<StoredRecordFinding>> {
    let schema_expected = ryeos_api::handlers::bundle_release::PLATFORM_EVIDENCE_SCHEMA;
    let version_expected = ryeos_api::handlers::bundle_release::PLATFORM_EVIDENCE_SCHEMA_VERSION;
    let damaged = |reason: &str| format!("{} {reason}", file.display());
    let catalogs = section
        .get("catalogs")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| damaged("has no `catalogs` list"))?;
    let mut found = Vec::new();
    for catalog in catalogs {
        let evidence = catalog
            .get("calibration_execution_environment")
            .and_then(|environment| environment.get("platform"))
            .and_then(|platform| platform.get("qualification_probe_evidence"))
            .filter(|evidence| evidence.is_object())
            .ok_or_else(|| damaged("has a catalog with no platform qualification evidence"))?;
        let schema = evidence.get("schema").and_then(serde_json::Value::as_str);
        let version = evidence
            .get("schema_version")
            .and_then(serde_json::Value::as_u64);
        let shown = |value: Option<String>| value.unwrap_or_else(|| "absent".to_owned());
        if schema != Some(schema_expected) || version != Some(version_expected) {
            found.push(StoredRecordFinding {
                record_kind: "calibration platform evidence",
                file: file.display().to_string(),
                found: format!(
                    "{} version {}",
                    shown(schema.map(str::to_owned)),
                    shown(version.map(|version| version.to_string()))
                ),
                expected: format!("{schema_expected} version {version_expected}"),
                cure: "run release calibration again on this release-authority node (the `ryeos/bundle-release/authority-calibrate` graph); a node that is not a release authority needs nothing".to_owned(),
            });
        }
    }
    found.dedup();
    Ok(found)
}

/// Reader 4: the calibration policy the node stores in its signed policy
/// generation, read meaning-blind through the generation's own reader.
fn detect_calibration_evidence(app_root: &Path) -> Observed<Vec<StoredRecordFinding>> {
    use ryeos_node_runtime::node_policy::generation;
    use ryeos_node_runtime::node_policy::sections::bundle_publication::SECTION_NAME;
    let directory = generation::policy_directory(app_root);
    let present = lillux::PinnedDirectory::open(&directory)
        .map_err(|error| format!("{}: {error:#}", directory.display()))?;
    if present.is_none() {
        return Ok(Vec::new());
    }
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .map_err(|error| format!("load node signer registry ({}): {error}", error.code()))?;
    let Some(installed) = generation::read_installed_policy_bodies(app_root, &trust)
        .map_err(|error| format!("{}: {error:#}", directory.display()))?
    else {
        return Ok(Vec::new());
    };
    match installed.policies.get(SECTION_NAME) {
        Some(section) => {
            platform_evidence_findings(&directory.join(format!("{SECTION_NAME}.yaml")), section)
        }
        None => Ok(Vec::new()),
    }
}

/// Reader 5: the accounting ledger's stored schema, from the file header
/// alone.
///
/// Mirrors the open gate and `ryeos node reset accounting-ledger`
/// (`inspect` in `accounting_reset.rs`): the same `read_ledger_header` over a
/// pinned no-follow directory handle on the runtime state directory, the same
/// `wal_is_empty` refusal (a pending write-ahead log means the header may be
/// stale, so the version is not interpreted), and the same classification: a
/// file that is not an accounting ledger is refused, a stored version below
/// this build's is the reset cure, a newer one is never reset. The database
/// is never opened, so nothing is created, read as rows or modified. An
/// absent ledger has no finding.
fn detect_accounting_ledger(app_root: &Path) -> Observed<Vec<StoredRecordFinding>> {
    use ryeos_app::accounting_db::{
        ACCOUNTING_APP_ID, ACCOUNTING_DB_FILENAME, ACCOUNTING_SCHEMA_VERSION,
    };
    use ryeos_app::accounting_version::{read_ledger_header, wal_is_empty};
    let runtime_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).state();
    let ledger = runtime_dir.join(ACCOUNTING_DB_FILENAME);
    let unobserved = |reason: &str| format!("{}: {reason}", ledger.display());
    let Some(runtime) = lillux::PinnedDirectory::open(&runtime_dir)
        .map_err(|error| unobserved(&format!("{error:#}")))?
    else {
        return Ok(Vec::new());
    };
    let Some(header) =
        read_ledger_header(&runtime).map_err(|error| unobserved(&format!("{error:#}")))?
    else {
        return Ok(Vec::new());
    };
    // A pending write-ahead log means the header may be stale (a node that
    // is running, or stopped uncleanly, has one by design), so the version is
    // not read here and the check must not block `ryeos start`: the daemon's
    // own open gate reads the ledger through SQLite and refuses an older one
    // with the reset cure.
    if !wal_is_empty(&runtime).map_err(|error| unobserved(&format!("{error:#}")))? {
        return Ok(Vec::new());
    }
    if header.application_id != ACCOUNTING_APP_ID || header.user_version < 1 {
        return Err(unobserved(&format!(
            "the file is not an accounting ledger (application id {}, schema {})",
            header.application_id, header.user_version
        )));
    }
    let stored = header.user_version;
    if stored == ACCOUNTING_SCHEMA_VERSION {
        return Ok(Vec::new());
    }
    let cure = if stored < ACCOUNTING_SCHEMA_VERSION {
        "with the node stopped, run `ryeos node reset accounting-ledger --confirm`; it clears the ledger and its financial anchor: unsettled reservations and spend in the old ledger are lost (copy accounting.sqlite3 first to keep it)"
    } else {
        "this build cannot read a newer ledger: run the build that wrote it, or restore an older ledger; no reset is offered"
    };
    Ok(vec![StoredRecordFinding {
        record_kind: "accounting ledger",
        file: ledger.display().to_string(),
        found: stored.to_string(),
        expected: ACCOUNTING_SCHEMA_VERSION.to_string(),
        cure: cure.to_owned(),
    }])
}

/// The operator-authored provider configs live in node space, at
/// `<app>/.ryeos/config/ryeos-runtime/model-providers/`: the node-config
/// root the engine adds to launch-config lookup. Bundle-shipped provider
/// configs are signed with the bundle and checked by the bundle-drift
/// detector, not here.
const NODE_PROVIDER_CONFIG_DIR: &str = "config/ryeos-runtime/model-providers";
/// Reader 6 reads at most this many provider config documents.
const MAX_PROVIDER_CONFIG_DOCUMENTS: usize = 256;
/// Reader 6 reads at most this many bytes of one provider config document.
const MAX_PROVIDER_CONFIG_DOCUMENT_BYTES: u64 = 1024 * 1024;
/// Reader 6 reads at most this many bytes of provider configs in all.
const MAX_PROVIDER_CONFIG_DIRECTORY_BYTES: u64 = 8 * 1024 * 1024;
/// Reader 6 observes at most this many directory entries (files and
/// directories) in the walk, one directory level below the config directory.
const MAX_PROVIDER_CONFIG_TRAVERSAL_ENTRIES: usize = MAX_PROVIDER_CONFIG_DOCUMENTS * 2;

/// Parse one stored YAML document far enough to read its fields: the
/// signature line is removed first and nothing is verified. The document is
/// read as a generic value, never as a provider config.
fn peek_yaml_document(bytes: &[u8]) -> std::result::Result<serde_json::Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "is not UTF-8".to_owned())?;
    let body = lillux::signature::strip_signature_lines_with_envelope(text, "#", None);
    serde_yaml::from_str(&body).map_err(|error| format!("is not YAML ({error})"))
}

/// Reader 6 over one provider config document: the `schema_version` of each
/// tariff and charge-cap document its `spend_authority` carries, at the
/// config's top level and in each of its profiles.
///
/// Mirrors the config load of `ProviderConfig` in `directive-definition`:
/// `SpendTariffDocument::validate` and `ProviderChargeCapContract::validate`
/// refuse any `schema_version` other than the current constant, and the typed
/// documents require that member as an integer, so a tariff or cap whose
/// `schema_version` is missing or not a non-negative integer does not load
/// (damaged here), while any integer other than the current one is a finding.
/// A config with no `spend_authority`, tariff or cap has nothing to check.
fn provider_config_findings(
    file: &Path,
    document: &serde_json::Value,
) -> Observed<Vec<StoredRecordFinding>> {
    use ryeos_app::accounting_version::{
        PROVIDER_CHARGE_CAP_SCHEMA_VERSION, SPEND_TARIFF_SCHEMA_VERSION,
    };
    let damaged = |reason: &str| format!("{} {reason}", file.display());
    let top = document
        .as_object()
        .ok_or_else(|| damaged("is not a mapping"))?;
    let mut authorities = vec![top];
    if let Some(profiles) = top.get("profiles").filter(|value| !value.is_null()) {
        for profile in profiles
            .as_array()
            .ok_or_else(|| damaged("has `profiles` that is not a list"))?
        {
            authorities.push(
                profile
                    .as_object()
                    .ok_or_else(|| damaged("has a profile that is not a mapping"))?,
            );
        }
    }
    let mut refused = BTreeSet::new();
    for owner in authorities {
        let Some(authority) = owner
            .get("spend_authority")
            .filter(|value| !value.is_null())
        else {
            continue;
        };
        let authority = authority
            .as_object()
            .ok_or_else(|| damaged("has a `spend_authority` that is not a mapping"))?;
        for (member, record_kind, current) in [
            (
                "tariff",
                "provider config tariff",
                SPEND_TARIFF_SCHEMA_VERSION,
            ),
            (
                "request_charge_cap",
                "provider config charge cap",
                PROVIDER_CHARGE_CAP_SCHEMA_VERSION,
            ),
        ] {
            let Some(contract) = authority.get(member).filter(|value| !value.is_null()) else {
                continue;
            };
            let found = contract
                .get("schema_version")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| {
                    damaged(&format!("has a {member} with no `schema_version` number"))
                })?;
            if found != u64::from(current) {
                refused.insert((record_kind, found, current));
            }
        }
    }
    Ok(refused
        .into_iter()
        .map(|(record_kind, found, current)| StoredRecordFinding {
            record_kind,
            file: file.display().to_string(),
            found: found.to_string(),
            expected: current.to_string(),
            cure: format!(
                "rewrite the document: change `schema_version` to {current} and `currency` to `unit` (the same label), set `reported_cost_unit` to match, and re-sign the config; see the release notes entry for SPEND_TARIFF_SCHEMA_VERSION"
            ),
        })
        .collect())
}

/// Reader 6 over the node-space provider config directory: a bounded
/// no-follow walk (document count, document size, aggregate size, traversal
/// entries, one directory level), reading each `*.yaml` or `*.yml` as a
/// generic document. An absent directory has no finding.
fn detect_provider_config_spend_schemas(app_root: &Path) -> Observed<Vec<StoredRecordFinding>> {
    let root = app_root
        .join(ryeos_engine::AI_DIR)
        .join(NODE_PROVIDER_CONFIG_DIR);
    let mut found = Vec::new();
    let mut documents = 0_usize;
    let mut total = 0_u64;
    lillux::visit_regular_files_no_follow_bounded(
        &root,
        lillux::DirectoryTraversalBudget::new(MAX_PROVIDER_CONFIG_TRAVERSAL_ENTRIES, 1),
        |_, _| Ok(false),
        |relative, file| {
            if !matches!(
                relative.extension().and_then(std::ffi::OsStr::to_str),
                Some("yaml" | "yml")
            ) {
                return Ok(());
            }
            documents += 1;
            if documents > MAX_PROVIDER_CONFIG_DOCUMENTS {
                anyhow::bail!("the provider config directory exceeds {MAX_PROVIDER_CONFIG_DOCUMENTS} documents");
            }
            let bytes =
                lillux::read_open_regular_file_bounded(file, MAX_PROVIDER_CONFIG_DOCUMENT_BYTES)?;
            total = total.saturating_add(bytes.len() as u64);
            if total > MAX_PROVIDER_CONFIG_DIRECTORY_BYTES {
                anyhow::bail!(
                    "the provider config directory exceeds {MAX_PROVIDER_CONFIG_DIRECTORY_BYTES} aggregate bytes"
                );
            }
            let path = root.join(relative);
            let peeked = peek_yaml_document(&bytes)
                .map_err(|reason| anyhow::anyhow!("{} {reason}", path.display()))?;
            found.extend(provider_config_findings(&path, &peeked).map_err(anyhow::Error::msg)?);
            Ok(())
        },
    )
    .map_err(|error| format!("{}: {error:#}", root.display()))?;
    found.sort_by(|a, b| a.file.cmp(&b.file).then(a.record_kind.cmp(b.record_kind)));
    Ok(found)
}

const REGISTRY_PIN_CURE: &str = "remove the file, then pin the registry again with `ryeos registry add`, giving the node fingerprint as 64 lowercase hex";

/// Reader 8: the `node_fingerprint` of each registry pin record. An earlier
/// build accepted a pin fingerprint in any letter case and stored it as
/// typed; this build reads it with `lillux::crypto::Fingerprint::parse`
/// (exactly 64 lowercase hex), so a record whose fingerprint does not parse
/// is refused on load. This reader peeks that one field, unverified, with
/// the signature line removed; a pin that is not a `.yaml` file is not read,
/// and a record without the field, or that is not YAML, is damaged.
fn detect_registry_pin_fingerprints(app_root: &Path) -> Observed<Vec<StoredRecordFinding>> {
    use ryeos_engine::trust::{
        MAX_TRUST_DIRECTORY_BYTES, MAX_TRUST_DOCUMENT_BYTES, MAX_TRUST_DOCUMENTS,
        MAX_TRUST_TRAVERSAL_ENTRIES,
    };
    let root = ryeos_api::registry_pin::registry_pins_dir(app_root);
    let mut found = Vec::new();
    let mut documents = 0_usize;
    let mut total = 0_u64;
    lillux::visit_regular_files_no_follow_bounded(
        &root,
        lillux::DirectoryTraversalBudget::new(MAX_TRUST_TRAVERSAL_ENTRIES, 1),
        |_, _| Ok(false),
        |relative, file| {
            let name = relative
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .unwrap_or_default();
            if relative.components().count() != 1 || !name.ends_with(".yaml") {
                return Ok(());
            }
            documents += 1;
            if documents > MAX_TRUST_DOCUMENTS {
                anyhow::bail!("the registry pin store exceeds {MAX_TRUST_DOCUMENTS} documents");
            }
            let bytes = lillux::read_open_regular_file_bounded(file, MAX_TRUST_DOCUMENT_BYTES)?;
            total = total.saturating_add(bytes.len() as u64);
            if total > MAX_TRUST_DIRECTORY_BYTES {
                anyhow::bail!(
                    "the registry pin store exceeds {MAX_TRUST_DIRECTORY_BYTES} aggregate bytes"
                );
            }
            let path = root.join(relative);
            let fingerprint = peek_registry_pin_fingerprint(&bytes)
                .map_err(|reason| anyhow::anyhow!("{} {reason}", path.display()))?;
            if lillux::crypto::Fingerprint::parse(&fingerprint).is_err() {
                found.push(StoredRecordFinding {
                    record_kind: "registry pin",
                    file: path.display().to_string(),
                    found: format!("node_fingerprint `{fingerprint}`"),
                    expected: "node_fingerprint of 64 lowercase hex".to_owned(),
                    cure: REGISTRY_PIN_CURE.to_owned(),
                });
            }
            Ok(())
        },
    )
    .map_err(|error| format!("{}: {error:#}", root.display()))?;
    found.sort_by(|a, b| a.file.cmp(&b.file));
    Ok(found)
}

/// The `node_fingerprint` text of one registry pin record, as the record
/// stores it: the signature line removed, nothing verified.
fn peek_registry_pin_fingerprint(bytes: &[u8]) -> std::result::Result<String, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "is not UTF-8".to_owned())?;
    let body = lillux::signature::strip_signature_lines_with_envelope(text, "#", None);
    let document: serde_yaml::Value =
        serde_yaml::from_str(&body).map_err(|error| format!("is not YAML ({error})"))?;
    document
        .get("node_fingerprint")
        .and_then(serde_yaml::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "has no `node_fingerprint` text".to_owned())
}

/// Observe the node. `drift` runs the two detectors that compare the node
/// with the new bundle tree (D3b, D4b); without it they report no difference.
async fn observe(
    env: &ryeos_node::LocalLifecycleEnv,
    source: PathBuf,
    source_explicit: bool,
    host_flags: HostValues,
    drift: bool,
    section_choices: SectionChoices,
) -> Result<Facts> {
    let app_root = env.config().app_root.clone();
    let running = detect_running(env).await?;
    let (host_binding, journal) = detect_host(&app_root);
    let recorded_substrate = detect_recorded_substrate(&app_root);
    let (bundle_drift, profile_drift) = if drift {
        (
            detect_bundle_drift(&app_root, &source, &recorded_substrate),
            detect_profile_drift(&app_root, &source, &recorded_substrate),
        )
    } else {
        (
            Ok(BundleDrift::default()),
            detect_profile_record_only(&app_root, &recorded_substrate),
        )
    };
    let named_profile = load_named_shipped_profile(&app_root, &source, &recorded_substrate);
    Ok(Facts {
        running,
        host_flags,
        host_binding,
        journal,
        bundles: detect_bundles(&app_root),
        policy: detect_policy(&app_root),
        bundle_drift,
        unadmitted_bundles: detect_unadmitted_bundles(&app_root),
        profile_drift,
        policy_generation: detect_policy_generation(&app_root),
        shipped_profile_digest: shipped_profile_digest_of(&named_profile),
        policy_sections: policy_sections_of(&app_root, &named_profile),
        policy_kind_check: policy_kind_check_of(
            &app_root,
            &source,
            &named_profile,
            &section_choices,
        ),
        bundles_kind_check: bundles_kind_check_of(&app_root, &source),
        recorded_substrate,
        section_choices,
        new_substrate_digest: detect_new_substrate(&source),
        stored_epoch: detect_stored_epoch(&app_root),
        current_epoch: ryeos_app::runtime_db::RuntimeDb::current_operator_schema_epoch(),
        restart_inhibited: detect_restart_inhibited(&app_root),
        stored_records: detect_stored_records(&app_root),
        first_holder_additions: crate::node_upgrade_first_holder::detect(&app_root),
        first_holder_scope_confirmation: None,
        app_root,
        source,
        source_explicit,
    })
}

// ── Pending-upgrade check ───────────────────────────────────────────────

/// The first thing in a plan that stops the node being left as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Finding {
    pub(crate) title: String,
    pub(crate) reason: String,
    /// A check failed to read what it needs; reported before any finding.
    pub(crate) check_failed: bool,
}

impl Finding {
    pub(crate) fn summary(&self) -> String {
        format!("{}: {}", self.title, self.reason)
    }
}

/// Step kinds that carry the node to a running state without changing it.
const UNCHANGING_STEP_KINDS: [&str; 4] = ["stop", "allow_restart", "doctor", "start"];

/// The plan finding that explains a node-changing step, by the line prefixes
/// the plan builder gives the detector results behind that step.
fn step_reason(plan: &Plan, step: &Step) -> String {
    let prefixes: &[&str] = match step.kind {
        "host_retire" | "host_setup" => &["host binding:"],
        "init" => &[
            "installed bundles: need",
            "installed bundles: differ",
            "policy generation: does not",
            "policy generation: built from",
            "substrate identity: recorded",
        ],
        "epoch_reset" => &["runtime epoch:"],
        _ => &[],
    };
    plan.findings
        .iter()
        .find(|line| prefixes.iter().any(|prefix| line.starts_with(prefix)))
        .cloned()
        .or_else(|| step.notes.first().cloned())
        .unwrap_or_else(|| step.title.clone())
}

/// The first node-changing step of the plan, else its first blocker; `None`
/// when the plan only restarts the node or has nothing to do.
pub(crate) fn first_upgrade_finding(plan: &Plan) -> Option<Finding> {
    if let Some(blocker) = plan
        .blockers
        .iter()
        .find(|blocker| CHECK_FAILED_KINDS.contains(&blocker.kind))
    {
        return Some(Finding {
            title: blocker.kind.to_owned(),
            reason: blocker.detail.clone(),
            check_failed: true,
        });
    }
    if let Some(step) = plan
        .steps
        .iter()
        .find(|step| !UNCHANGING_STEP_KINDS.contains(&step.kind))
    {
        return Some(Finding {
            title: step.title.clone(),
            reason: step_reason(plan, step),
            check_failed: false,
        });
    }
    plan.blockers.first().map(|blocker| Finding {
        title: blocker.kind.to_owned(),
        reason: blocker.detail.clone(),
        check_failed: false,
    })
}

/// The command that shows the plan for a node.
pub(crate) fn dry_run_command(app_root: &Path) -> String {
    command_line(&[
        "ryeos".to_owned(),
        "node".to_owned(),
        "upgrade".to_owned(),
        "--app-root".to_owned(),
        path_arg(app_root),
        "--dry-run".to_owned(),
    ])
}

/// A node that records a substrate protocol other than the native one is not
/// upgraded through native binaries, so the identity of the installed native
/// binaries says nothing about it: treat the substrate as unchanged.
fn ignore_native_substrate_for_other_protocols(facts: &mut Facts) {
    if let Ok(recorded) = &facts.recorded_substrate
        && recorded.protocol != ryeos_node::native_substrate::NATIVE_SUBSTRATE_PROTOCOL
    {
        facts.new_substrate_digest = Ok(recorded.image_digest.clone());
    }
}

/// The pending upgrade of an initialized node, found by the same read-only
/// detectors and plan as `ryeos node upgrade --dry-run`; `None` when the node
/// is not initialized or needs no upgrade. Starts no daemon and writes nothing.
pub(crate) async fn pending_upgrade(
    env: &ryeos_node::LocalLifecycleEnv,
    check: UpgradeCheck,
) -> Result<Option<Finding>> {
    if matches!(
        ryeos_node::status::status(env).await?,
        ryeos_node::LifecycleStatus::NotInitialized { .. }
    ) {
        return Ok(None);
    }
    let source = crate::lifecycle_commands::resolve_bundle_source(None).unwrap_or_default();
    let drift = check == UpgradeCheck::Doctor;
    let mut facts = observe(
        env,
        source,
        false,
        HostValues::default(),
        drift,
        SectionChoices::default(),
    )
    .await?;
    match check {
        UpgradeCheck::Start => {
            // A node that is already up is the start path's own business.
            if facts.running {
                return Ok(None);
            }
            // A node whose bundles or policy are older than the new tree but
            // still valid starts as it is.
            neutralise_drift(&mut facts);
        }
        UpgradeCheck::Doctor => {}
    }
    ignore_native_substrate_for_other_protocols(&mut facts);
    Ok(first_upgrade_finding(&build_plan(&facts)))
}

/// Which caller asks for the pending upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpgradeCheck {
    /// `ryeos start`: every finding, except that a running node is left to
    /// the start path. The recorded substrate identity is signed into release
    /// and bundle-set evidence as the running substrate, so a node whose
    /// binaries no longer match it does not start until it is upgraded.
    Start,
    /// `ryeos node doctor`: every finding the dry run would plan.
    Doctor,
}

/// The refusal `ryeos start` gives a node with a pending upgrade.
pub(crate) fn upgrade_required_refusal(app_root: &Path, finding: &Finding) -> Refusal {
    Refusal {
        code: if finding.check_failed {
            CODE_CHECK_FAILED
        } else {
            CODE_UPGRADE_REQUIRED
        },
        detail: format!(
            "{}; run `{}` to see the plan",
            finding.summary(),
            dry_run_command(app_root)
        ),
    }
}

/// `ryeos start` preflight: the refusal for a node with a pending upgrade.
pub(crate) async fn upgrade_required(
    env: &ryeos_node::LocalLifecycleEnv,
) -> Result<Option<Refusal>> {
    Ok(pending_upgrade(env, UpgradeCheck::Start)
        .await?
        .map(|finding| upgrade_required_refusal(&env.config().app_root, &finding)))
}

/// Print a refusal as a banner and return the failure that ends the command.
pub(crate) fn report_refusal(console: &crate::tty::Console, refusal: &Refusal) -> anyhow::Error {
    let mut banner = crate::tty::StatusBanner::new(crate::tty::Tone::Danger, "REFUSED");
    banner.detail = Some(refusal.detail.clone());
    banner
        .rows
        .push(crate::tty::Row::key_value("code", refusal.code));
    let _ = console.status(&banner);
    ReportedLocalFailure(format!("{}: {}", refusal.code, refusal.detail)).into()
}

// ── Command ─────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node upgrade",
    about = "Plan the upgrade of an existing node to newly installed binaries and bundles.",
    long_about = "Observes a node with read-only detectors and prints the ordered commands that bring it onto the newly installed binaries and bundle tree, with a plan digest. Nothing is changed. Pass the digest back with --confirm to apply the plan: the steps a node user can run (init, execution-history reset, allow-restart, doctor) run in order through their own verbs, and the apply stops at the first step that needs administrator rights, printing it and every later step as exact commands to run; re-run the dry run afterwards, since nothing is remembered between runs. The apply refuses while a daemon is running and never stops or starts one. A policy replacement names each changed operator section that is wider than the shipped profile or has no judge in --keep-section or --reset-section; the apply refuses until each is named. A plan that resets execution history needs --reset-execution-history; one whose init replaces the policy generation or the substrate identity needs --replace-node-policy-generation or --replace-substrate-identity.",
    no_binary_name = true,
    disable_help_flag = true
)]
pub(crate) struct NodeUpgradeArgs {
    /// Bundle tree to install from. Defaults to the bundle tree beside the
    /// running binary (`<prefix>/share/ryeos` for `<prefix>/bin/ryeos`).
    #[arg(long)]
    source: Option<PathBuf>,

    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Print the plan and change nothing, even with --confirm.
    #[arg(long)]
    dry_run: bool,

    /// Apply the plan with this digest (`sha256:<hex>`, from a plan print).
    #[arg(long, value_name = "PLAN_DIGEST")]
    confirm: Option<String>,

    /// Finite enclosing memory ceiling for host setup, in bytes or with a
    /// unit; used only when the host association must be set up again.
    #[arg(long, value_parser = parse_byte_size)]
    node_memory_bytes: Option<u64>,

    /// Finite enclosing task ceiling for host setup.
    #[arg(long)]
    node_processes: Option<u32>,

    /// Memory kept for the daemon inside the memory ceiling, for host setup.
    #[arg(long, value_parser = parse_byte_size)]
    controller_reserve_bytes: Option<u64>,

    /// The daemon's oom_score_adj for host setup, -999 to -1.
    #[arg(long, allow_hyphen_values = true)]
    controller_oom_score_adj: Option<i16>,

    /// Allow the plan's execution-history reset, which discards the node's
    /// execution history. Required when the plan has that step.
    #[arg(long)]
    reset_execution_history: bool,

    /// Allow the plan's init to replace the node policy generation with the
    /// shipped profile. Required when the plan's init carries that flag.
    #[arg(long)]
    replace_node_policy_generation: bool,

    /// Allow the plan's init to replace the recorded substrate identity.
    /// Required when the plan's init carries that flag.
    #[arg(long)]
    replace_substrate_identity: bool,

    /// Keep this section's installed policy through the init's policy
    /// replacement (repeatable), as `ryeos init --keep-section` takes it.
    /// Required for each changed operator section that is judged wider or has
    /// no judge, and for each differing section of a generation that predates
    /// the operator record.
    #[arg(long = "keep-section", action = clap::ArgAction::Append, value_name = "SECTION")]
    keep_section: Vec<String>,

    /// Take this section from the shipped profile even if an operator applied
    /// it (repeatable), as `ryeos init --reset-section` takes it.
    #[arg(long = "reset-section", action = clap::ArgAction::Append, value_name = "SECTION")]
    reset_section: Vec<String>,

    /// The digest of the capabilities this plan shows the first holder's
    /// grant lacks. The plan's init adds them, signed with the first holder's
    /// key, only with it; an unattended upgrade adds none.
    #[arg(long, value_name = "DIGEST")]
    confirm_first_holder_scope_additions: Option<String>,

    /// Emit the plan as JSON.
    #[arg(long)]
    json: bool,
}

/// Quote one word for display in a shell command line.
fn shell_word(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./:=@%+,".contains(c));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

fn command_line(argv: &[String]) -> String {
    argv.iter()
        .map(|word| shell_word(word))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The apply command for a plan with this digest.
fn apply_line(plan: &Plan, digest: &str) -> String {
    let mut argv = vec![
        "ryeos".to_owned(),
        "node".to_owned(),
        "upgrade".to_owned(),
        "--app-root".to_owned(),
        path_arg(&plan.app_root),
    ];
    argv.extend(plan.apply_flags.iter().cloned());
    argv.push("--confirm".to_owned());
    argv.push(digest.to_owned());
    command_line(&argv)
}

fn plan_lines(plan: &Plan, digest: Option<&str>) -> Vec<String> {
    let mut lines = Vec::new();
    if plan.is_empty() {
        lines.push("nothing to upgrade".to_owned());
        lines.push(
            "  the new binaries run on this node in place: its runtime epoch and installed bundles match this build, so no reset and no reinstall is planned"
                .to_owned(),
        );
        lines.extend(
            plan.findings
                .iter()
                .filter(|finding| finding.starts_with("runtime epoch:"))
                .map(|finding| format!("  {finding}")),
        );
        return lines;
    }
    lines.push(format!("upgrade plan for {}", plan.app_root.display()));
    lines.push(format!("source: {}", plan.source.display()));
    for finding in &plan.findings {
        lines.push(format!("  {finding}"));
    }
    for blocker in &plan.blockers {
        lines.push(format!("blocked ({}): {}", blocker.kind, blocker.detail));
    }
    for (index, step) in plan.steps.iter().enumerate() {
        let marker = if step.administrator {
            " [administrator]"
        } else {
            ""
        };
        lines.push(format!(
            "{}. {}{marker}: {}",
            index + 1,
            step.title,
            command_line(&step.argv)
        ));
        for flag in &step.missing {
            lines.push(format!("     {MISSING}: pass {flag} to this command"));
        }
        for note in &step.notes {
            lines.push(format!("     {note}"));
        }
    }
    if let Some(digest) = digest {
        lines.push(format!("plan digest: {digest}"));
        lines.push(format!("apply with: {}", apply_line(plan, digest)));
    }
    lines
}

fn plan_json(plan: &Plan, digest: Option<&str>) -> Result<serde_json::Value> {
    let mut value = serde_json::to_value(plan)?;
    value["nothing_to_upgrade"] = json!(plan.is_empty());
    value["plan_digest"] = json!(digest);
    value["apply_with"] = json!(digest.map(|digest| apply_line(plan, digest)));
    Ok(value)
}

/// A typed refusal: the code is its own field, never only a message prefix.
pub(crate) struct Refusal {
    pub(crate) code: &'static str,
    pub(crate) detail: String,
}

/// Print the plan and, when there is one, the refusal that follows it: one
/// JSON object in machine mode, the plan lines and a banner otherwise.
fn emit(
    console: &crate::tty::Console,
    json_output: bool,
    plan: &Plan,
    digest: Option<&str>,
    refusal: Option<&Refusal>,
) -> Result<()> {
    if json_output {
        let mut value = plan_json(plan, digest)?;
        if let Some(refusal) = refusal {
            value["refusal"] = json!({ "code": refusal.code, "detail": refusal.detail });
        }
        crate::tty::write_json(&value)?;
    } else {
        console.text(&plan_lines(plan, digest).join("\n"))?;
        if let Some(refusal) = refusal {
            let mut banner = crate::tty::StatusBanner::new(crate::tty::Tone::Danger, "REFUSED");
            banner.detail = Some(refusal.detail.clone());
            banner
                .rows
                .push(crate::tty::Row::key_value("code", refusal.code));
            console.status(&banner)?;
        }
    }
    match refusal {
        Some(refusal) => {
            Err(ReportedLocalFailure(format!("{}: {}", refusal.code, refusal.detail)).into())
        }
        None => Ok(()),
    }
}

/// Whether the confirmed digest names a plan other than the one observed now.
fn confirmation_stale(confirmed: &str, current: Option<&str>) -> bool {
    Some(confirmed) != current
}

/// The confirmed digest names another plan than the one observed now: the
/// node or the installed tree changed since the dry run, or the digest was
/// mistyped. Nothing is applied; the operator re-runs the dry run.
fn plan_changed(confirmed: &str, current: Option<&str>) -> Refusal {
    Refusal {
        code: CODE_PLAN_CHANGED,
        detail: format!(
            "--confirm names plan {confirmed} but the plan observed now is {}; run the dry run again",
            current.unwrap_or("empty")
        ),
    }
}

/// The operator's own consent to the destructive or trust-bearing steps of a
/// plan. The plan digest names the plan; these name what it may discard.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ApplyFlags {
    reset_execution_history: bool,
    replace_node_policy_generation: bool,
    replace_substrate_identity: bool,
}

/// Step kinds the apply runs in this process, through the verb's own code. The
/// stop and start steps are printed for the operator; the apply never stops or
/// starts a daemon.
fn runs_in_process(kind: &str) -> bool {
    matches!(kind, "init" | "epoch_reset" | "allow_restart" | "doctor")
}

/// The steps before the first administrator step, and the rest starting at it.
fn split_at_administrator(plan: &Plan) -> (&[Step], &[Step]) {
    let at = plan
        .steps
        .iter()
        .position(|step| step.administrator)
        .unwrap_or(plan.steps.len());
    plan.steps.split_at(at)
}

fn step_text(step: &Step) -> String {
    format!(
        "{}{}",
        step.title,
        if step.notes.is_empty() {
            String::new()
        } else {
            format!(" ({})", step.notes.join("; "))
        }
    )
}

/// What must hold before any step runs: no blocker, no running daemon, every
/// destructive flag given, and no value still missing from a step that runs.
fn apply_preconditions(plan: &Plan, flags: ApplyFlags) -> std::result::Result<(), Refusal> {
    if !plan.blockers.is_empty() {
        return Err(blocked_refusal(plan));
    }
    if !plan.section_choices_needed.is_empty() {
        return Err(Refusal {
            code: CODE_SECTION_CHOICE_REQUIRED,
            detail: format!(
                "these changed policy sections need a choice; name each with --keep-section <name> (carry the installed policy) or --reset-section <name> (take the shipped profile's): {}",
                plan.section_choices_needed.join(", ")
            ),
        });
    }
    if plan.steps.iter().any(|step| step.kind == "stop") {
        return Err(Refusal {
            code: CODE_NODE_RUNNING,
            detail: "a daemon is running; the apply never stops one. Stop it with the plan's stop step, then run the dry run again".to_owned(),
        });
    }
    let (runnable, _) = split_at_administrator(plan);
    let mut needed = Vec::new();
    for step in runnable {
        let carries = |flag: &str| step.argv.iter().any(|arg| arg == flag);
        for (flag, given, required) in [
            (
                "--reset-execution-history",
                flags.reset_execution_history,
                step.kind == "epoch_reset",
            ),
            (
                "--replace-node-policy-generation",
                flags.replace_node_policy_generation,
                step_replaces_policy_generation(step),
            ),
            (
                "--replace-substrate-identity",
                flags.replace_substrate_identity,
                step.kind == "init" && carries("--replace-substrate-identity"),
            ),
        ] {
            if required && !given {
                needed.push(format!("{flag}: {}", step_text(step)));
            }
        }
    }
    if !needed.is_empty() {
        return Err(Refusal {
            code: CODE_FLAG_REQUIRED,
            detail: format!(
                "the plan needs the operator's consent to what it discards or replaces; add {}",
                needed.join("; add ")
            ),
        });
    }
    let incomplete: Vec<String> = runnable
        .iter()
        .filter(|step| runs_in_process(step.kind) && !step.missing.is_empty())
        .map(|step| format!("{} needs {}", step.title, step.missing.join(", ")))
        .collect();
    if !incomplete.is_empty() {
        return Err(Refusal {
            code: CODE_STEP_INCOMPLETE,
            detail: format!(
                "a step cannot run with a value still missing: {}",
                incomplete.join("; ")
            ),
        });
    }
    Ok(())
}

fn blocked_refusal(plan: &Plan) -> Refusal {
    let check_failed = plan
        .blockers
        .iter()
        .any(|blocker| CHECK_FAILED_KINDS.contains(&blocker.kind));
    Refusal {
        code: if check_failed {
            CODE_CHECK_FAILED
        } else {
            CODE_PLAN_BLOCKED
        },
        detail: plan
            .blockers
            .iter()
            .map(|blocker| format!("{}: {}", blocker.kind, blocker.detail))
            .collect::<Vec<_>>()
            .join("; "),
    }
}

/// One numbered command per step, for the steps the operator still has to run.
fn command_lines(steps: &[Step]) -> Vec<String> {
    steps
        .iter()
        .map(|step| format!("  {}: {}", step.title, command_line(&step.argv)))
        .collect()
}

/// Run one step through the verb's own entry point: the step's printed command
/// line, without the leading program name, is dispatched as the CLI would.
async fn run_step(step: &Step, console: &crate::tty::Console) -> Result<()> {
    let Some(verb_argv) = step.argv.get(1..).filter(|argv| !argv.is_empty()) else {
        anyhow::bail!("the step has no command line");
    };
    // The step names its node with `--app-root`; the steps' own verbs read
    // no more of the context than that.
    let app_root = crate::help_source::explicit_app_root(verb_argv)
        .unwrap_or_else(crate::lifecycle_commands::default_app_root);
    // A verb that is a package command item (init, start, stop, node host
    // setup) runs through its item, as the dispatcher would run it on a node.
    if crate::package_dispatch::run_package_resolved(
        verb_argv,
        &crate::help_source::load_installed_package_commands(),
        crate::package_dispatch::NodePresence::Present,
        crate::package_dispatch::BOOTSTRAP_HANDLERS,
        &crate::package_dispatch::CommandContext::new(&app_root, None),
        console,
    )
    .map_err(anyhow::Error::new)?
    .is_some()
    {
        return Ok(());
    }
    // The dispatcher reaches this verb again, so the future is boxed.
    match Box::pin(crate::lifecycle_commands::try_dispatch(verb_argv, console)).await {
        Ok(true) => Ok(()),
        Ok(false) => anyhow::bail!(
            "`{}` is not a verb this CLI runs itself",
            command_line(&step.argv)
        ),
        Err(error) => Err(anyhow::Error::new(error)),
    }
}

/// Print the end of an apply: what ran, then the refusal and the commands
/// still to run, or the closing line when nothing is left.
fn finish_apply(
    console: &crate::tty::Console,
    json_output: bool,
    ran: &[&Step],
    remaining: &[Step],
    refusal: Option<&Refusal>,
    start_line: Option<String>,
) -> Result<()> {
    if json_output {
        crate::tty::write_json(&json!({
            "ran": ran.iter().map(|step| json!({
                "kind": step.kind,
                "title": step.title,
                "argv": step.argv,
            })).collect::<Vec<_>>(),
            "remaining": remaining,
            "refusal": refusal.map(|r| json!({ "code": r.code, "detail": r.detail })),
            "start_with": start_line,
        }))?;
    } else {
        let mut lines = vec![format!("{} step(s) ran", ran.len())];
        lines.extend(ran.iter().map(|step| format!("  done: {}", step.title)));
        if !remaining.is_empty() {
            lines.push("still to run, in order:".to_owned());
            lines.extend(command_lines(remaining));
        }
        if let Some(start) = &start_line {
            lines.push(format!("start the node: {start}"));
        }
        console.text(&lines.join("\n"))?;
        if let Some(refusal) = refusal {
            let mut banner = crate::tty::StatusBanner::new(crate::tty::Tone::Danger, "REFUSED");
            banner.detail = Some(refusal.detail.clone());
            banner
                .rows
                .push(crate::tty::Row::key_value("code", refusal.code));
            console.status(&banner)?;
        }
    }
    match refusal {
        Some(refusal) => {
            Err(ReportedLocalFailure(format!("{}: {}", refusal.code, refusal.detail)).into())
        }
        None => Ok(()),
    }
}

/// Whether the plan observed between two steps still ends with the steps the
/// confirmed plan has left, comparing each step's kind and command line.
///
/// The plan builder drops the steps that only carry a node to a running state
/// (allow-restart, doctor, start) once nothing else changes the node, so a
/// residual plan with no steps also matches a remainder made of only those.
fn residual_matches(confirmed_remaining: &[Step], residual: &[Step]) -> bool {
    if residual.len() == confirmed_remaining.len()
        && residual
            .iter()
            .zip(confirmed_remaining)
            .all(|(now, confirmed)| now.kind == confirmed.kind && now.argv == confirmed.argv)
    {
        return true;
    }
    residual.is_empty()
        && confirmed_remaining
            .iter()
            .all(|step| UNCHANGING_STEP_KINDS.contains(&step.kind))
}

/// The refusal for an apply that finds another apply holding the node.
fn in_progress_refusal(held: &ryeos_node::upgrade_lock::UpgradeInProgress) -> Refusal {
    Refusal {
        code: CODE_UPGRADE_IN_PROGRESS,
        detail: format!(
            "another `ryeos node upgrade --confirm` is applying an upgrade to this node (pid {}; steps done: {}); wait for it to finish, then run the dry run again",
            held.pid,
            held.steps_text()
        ),
    }
}

/// Apply a plan whose preconditions hold: run the steps a node user can run,
/// in order, up to the first administrator step. Stops at the first failure.
/// Each step takes the node's state lock itself, through its own verb, while
/// the whole run holds the upgrade lock. Before each step the detectors run
/// again, and the step runs only if the plan they give still ends with the
/// confirmed steps that have not run yet.
async fn apply_plan(
    console: &crate::tty::Console,
    json_output: bool,
    plan: &Plan,
    env: &ryeos_node::LocalLifecycleEnv,
    facts: &Facts,
    lock: &mut ryeos_node::upgrade_lock::UpgradeLock,
) -> Result<()> {
    let (runnable, rest) = split_at_administrator(plan);
    let mut ran: Vec<&Step> = Vec::new();
    for (index, step) in runnable.iter().enumerate() {
        if !runs_in_process(step.kind) {
            continue;
        }
        let now = observe(
            env,
            facts.source.clone(),
            facts.source_explicit,
            facts.host_flags,
            true,
            facts.section_choices.clone(),
        )
        .await?;
        let residual = build_plan(&now);
        if !residual.blockers.is_empty() || !residual_matches(&plan.steps[index..], &residual.steps)
        {
            let refusal = Refusal {
                code: CODE_PLAN_CHANGED,
                detail: format!(
                    "the node changed while the apply ran: the plan observed before `{}` is not the confirmed plan's remaining steps; {} step(s) ran, and the plan observed now is shown below{}; run the dry run again",
                    step.title,
                    ran.len(),
                    if residual.blockers.is_empty() {
                        String::new()
                    } else {
                        format!(" (blocked: {})", blocked_refusal(&residual).detail)
                    }
                ),
            };
            return finish_apply(
                console,
                json_output,
                &ran,
                &residual.steps,
                Some(&refusal),
                None,
            );
        }
        if !json_output {
            console.text(&format!(
                "running: {}: {}",
                step.title,
                command_line(&step.argv)
            ))?;
        }
        let recorded = if step_replaces_policy_generation(step) {
            record_not_reapplied_sections(facts)
        } else {
            Ok(())
        };
        let outcome = match recorded {
            Ok(()) => run_step(step, console).await,
            Err(error) => Err(error),
        };
        if let Err(error) = outcome {
            let mut remaining: Vec<Step> = runnable[index + 1..].to_vec();
            remaining.extend(rest.iter().cloned());
            let refusal = Refusal {
                code: CODE_STEP_FAILED,
                detail: format!("step `{}` failed: {error:#}", step.title),
            };
            return finish_apply(console, json_output, &ran, &remaining, Some(&refusal), None);
        }
        ran.push(step);
        lock.record_step(step.kind)?;
    }
    if let Some(first) = rest.first() {
        let refusal = Refusal {
            code: CODE_STOPPED_AT_ADMINISTRATOR_STEP,
            detail: format!(
                "`{}` needs administrator rights and is never run by this command; run the steps below in order, then run the dry run again",
                first.title
            ),
        };
        return finish_apply(console, json_output, &ran, rest, Some(&refusal), None);
    }
    let start_line = plan
        .steps
        .iter()
        .find(|step| step.kind == "start")
        .map(|step| command_line(&step.argv));
    finish_apply(console, json_output, &ran, &[], None, start_line)
}

pub async fn run_node_upgrade_command(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeUpgradeArgs>(argv, console)? else {
        return Ok(());
    };
    let env = ryeos_node::LocalLifecycleEnv::load(args.app_root.clone())?;
    // One apply at a time, for its whole run, taken before the plan is
    // observed so two confirmations never interleave their steps.
    let mut upgrade_lock = None;
    if args.confirm.is_some() && !args.dry_run {
        match ryeos_node::upgrade_lock::UpgradeLock::acquire(&env.config().app_root) {
            Ok(lock) => upgrade_lock = Some(lock),
            Err(error) => {
                let Some(held) =
                    error.downcast_ref::<ryeos_node::upgrade_lock::UpgradeInProgress>()
                else {
                    return Err(error);
                };
                let refusal = in_progress_refusal(held);
                if args.json {
                    crate::tty::write_json(&json!({
                        "refusal": { "code": refusal.code, "detail": refusal.detail },
                    }))?;
                    return Err(ReportedLocalFailure(format!(
                        "{}: {}",
                        refusal.code, refusal.detail
                    ))
                    .into());
                }
                return Err(report_refusal(console, &refusal));
            }
        }
    }
    let source = crate::lifecycle_commands::resolve_bundle_source(args.source.clone())?;
    let host_flags = HostValues {
        node_memory_bytes: args.node_memory_bytes,
        node_processes: args.node_processes,
        controller_reserve_bytes: args.controller_reserve_bytes,
        controller_oom_score_adj: args.controller_oom_score_adj,
    };
    let section_choices = SectionChoices {
        keep: args.keep_section.iter().cloned().collect(),
        reset: args.reset_section.iter().cloned().collect(),
    };
    let mut facts = observe(
        &env,
        source,
        args.source.is_some(),
        host_flags,
        true,
        section_choices,
    )
    .await?;
    facts.first_holder_scope_confirmation = args.confirm_first_holder_scope_additions.clone();
    let plan = build_plan(&facts);
    let digest = if plan.is_empty() {
        None
    } else {
        Some(plan_digest(&plan)?)
    };
    // A plan with a blocker has nothing to apply, so it carries no digest.
    let shown = if plan.blockers.is_empty() {
        digest.as_deref()
    } else {
        None
    };
    let flags = ApplyFlags {
        reset_execution_history: args.reset_execution_history,
        replace_node_policy_generation: args.replace_node_policy_generation,
        replace_substrate_identity: args.replace_substrate_identity,
    };
    let mut apply = false;
    let refusal = if plan.blockers.is_empty() {
        match (&args.confirm, args.dry_run || plan.is_empty()) {
            (Some(confirmed), false) if confirmation_stale(confirmed, digest.as_deref()) => {
                Some(plan_changed(confirmed, digest.as_deref()))
            }
            (Some(_), false) => match apply_preconditions(&plan, flags) {
                Ok(()) => {
                    apply = true;
                    None
                }
                Err(refusal) => Some(refusal),
            },
            _ => None,
        }
    } else {
        Some(blocked_refusal(&plan))
    };
    if apply && let Some(lock) = upgrade_lock.as_mut() {
        return apply_plan(console, args.json, &plan, &env, &facts, lock).await;
    }
    emit(console, args.json, &plan, shown, refusal.as_ref())
}

mod remote_pins;

#[cfg(test)]
mod tests {
    use super::*;

    const OLD_DIGEST: &str =
        "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const NEW_DIGEST: &str =
        "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    fn recorded() -> RecordedSubstrate {
        RecordedSubstrate {
            image_digest: OLD_DIGEST.to_owned(),
            protocol: 1,
            node_profile: Some("standard".to_owned()),
            host_class: Some("local".to_owned()),
        }
    }

    /// A node that needs nothing: stopped, sound, same substrate, same epoch.
    fn settled() -> Facts {
        Facts {
            app_root: PathBuf::from("/srv/node"),
            source: PathBuf::from("/usr/share/ryeos"),
            source_explicit: false,
            running: false,
            host_flags: HostValues::default(),
            host_binding: HostBinding::Absent,
            journal: JournalState::None,
            bundles: Health::Sound,
            policy: Health::Sound,
            bundle_drift: Ok(BundleDrift::default()),
            unadmitted_bundles: Ok(UnadmittedBundles::default()),
            profile_drift: ProfileDrift::Unchanged,
            policy_generation: Ok(Some("sha256:generation-a".to_owned())),
            shipped_profile_digest: Ok(Some("sha256:profile-a".to_owned())),
            policy_sections: Ok(PolicySections::Listed {
                operator_record: true,
                own_sections: Vec::new(),
            }),
            policy_kind_check: Ok(Vec::new()),
            bundles_kind_check: Ok(Vec::new()),
            recorded_substrate: Ok(recorded()),
            section_choices: SectionChoices::default(),
            new_substrate_digest: Ok(OLD_DIGEST.to_owned()),
            stored_epoch: Ok(Some(7)),
            current_epoch: 7,
            restart_inhibited: false,
            stored_records: Ok(Vec::new()),
            first_holder_additions: None,
            first_holder_scope_confirmation: None,
        }
    }

    fn lacking() -> Facts {
        Facts {
            first_holder_additions: Some(crate::node_upgrade_first_holder::FirstHolderAdditions {
                scopes: vec!["ryeos.offline.node.example".to_owned()],
                confirmation: "d".repeat(64),
            }),
            ..settled()
        }
    }

    fn the_init(plan: &Plan) -> Vec<String> {
        plan.steps
            .iter()
            .find(|step| step.kind == "init")
            .expect("an init step")
            .argv
            .clone()
    }

    #[test]
    fn an_upgrade_without_the_digest_plans_the_init_without_the_addition_and_names_the_command() {
        let plan = build_plan(&lacking());
        assert!(plan.blockers.is_empty());
        assert!(
            !the_init(&plan)
                .iter()
                .any(|arg| arg == "--confirm-first-holder-scope-additions")
        );
        let finding = plan
            .findings
            .iter()
            .find(|finding| finding.contains("the first holder's grant lacks"))
            .expect("a finding");
        assert!(finding.contains(&"d".repeat(64)), "{finding}");
        assert!(finding.contains("ryeos.offline.node.example"), "{finding}");
    }

    #[test]
    fn an_upgrade_with_the_matching_digest_passes_it_to_the_init_and_another_digest_blocks() {
        let mut facts = lacking();
        facts.first_holder_scope_confirmation = Some("d".repeat(64));
        let argv = the_init(&build_plan(&facts));
        let at = argv
            .iter()
            .position(|arg| arg == "--confirm-first-holder-scope-additions")
            .expect("the flag");
        assert_eq!(argv[at + 1], "d".repeat(64));
        facts.first_holder_scope_confirmation = Some("e".repeat(64));
        let plan = build_plan(&facts);
        assert!(
            plan.blockers
                .iter()
                .any(|blocker| blocker.kind == "upgrade_scope_confirmation_mismatch")
        );
    }

    fn identity_fact(name: &str, installed: &str, source: &str) -> BundleIdentityFact {
        BundleIdentityFact {
            name: name.to_owned(),
            installed_digest: Some(installed.to_owned()),
            source_digest: Some(source.to_owned()),
        }
    }

    fn digest_of(facts: &Facts) -> String {
        plan_digest(&build_plan(facts)).unwrap()
    }

    #[test]
    fn a_same_version_source_bundle_with_new_content_moves_the_plan_digest() {
        let mut before = settled();
        if let Ok(drift) = &mut before.bundle_drift {
            drift.identities = vec![identity_fact("core", "sha256:a", "sha256:b")];
        }
        let mut after = before.clone();
        if let Ok(drift) = &mut after.bundle_drift {
            drift.identities = vec![identity_fact("core", "sha256:a", "sha256:c")];
        }
        assert_ne!(digest_of(&before), digest_of(&after));
        assert_eq!(digest_of(&before), digest_of(&before.clone()));
    }

    #[test]
    fn a_new_policy_generation_moves_the_plan_digest() {
        let before = settled();
        let mut after = settled();
        after.policy_generation = Ok(Some("sha256:generation-b".to_owned()));
        assert_ne!(digest_of(&before), digest_of(&after));
        let mut unread = settled();
        unread.policy_generation = Err("unreadable".to_owned());
        assert_ne!(digest_of(&before), digest_of(&unread));
    }

    #[test]
    fn a_confirmation_of_an_older_plan_is_refused_as_changed() {
        let mut before = settled();
        before.new_substrate_digest = Ok(NEW_DIGEST.to_owned());
        let mut after = before.clone();
        after.policy_generation = Ok(Some("sha256:generation-b".to_owned()));
        let confirmed = digest_of(&before);
        let current = digest_of(&after);
        assert!(!confirmation_stale(&confirmed, Some(&confirmed)));
        assert!(confirmation_stale(&confirmed, Some(&current)));
        assert_eq!(
            plan_changed(&confirmed, Some(&current)).code,
            CODE_PLAN_CHANGED
        );
    }

    fn kinds(plan: &Plan) -> Vec<&'static str> {
        plan.steps.iter().map(|step| step.kind).collect()
    }

    fn all_values() -> HostValues {
        HostValues {
            node_memory_bytes: Some(8 << 30),
            node_processes: Some(512),
            controller_reserve_bytes: Some(1 << 30),
            controller_oom_score_adj: Some(-500),
        }
    }

    #[test]
    fn a_settled_node_has_an_empty_plan() {
        let plan = build_plan(&settled());
        assert!(plan.is_empty());
        let lines = plan_lines(&plan, None);
        assert_eq!(lines[0], "nothing to upgrade");
        assert!(
            lines[1].contains("in place") && lines[1].contains("no reset and no reinstall"),
            "{lines:?}"
        );
        assert_eq!(lines[2], "  runtime epoch: 7 (current)");
        assert_eq!(lines.len(), 3, "{lines:?}");
        let mut running = settled();
        running.running = true;
        assert!(build_plan(&running).is_empty());
    }

    #[test]
    fn a_moved_epoch_alone_resets_the_store_and_a_moved_bundle_alone_reinstalls() {
        // The epoch moved, nothing installed did: the reset runs, no init.
        let mut epoch_moved = settled();
        epoch_moved.stored_epoch = Ok(Some(6));
        let plan = build_plan(&epoch_moved);
        assert!(!plan.is_empty());
        assert!(plan.steps.iter().any(|step| step.kind == "epoch_reset"));
        assert!(plan.steps.iter().all(|step| step.kind != "init"));
        assert!(plan_lines(&plan, None)[0].starts_with("upgrade plan"));

        // An installed bundle moved, the epoch did not: the init runs, no reset.
        let plan = build_plan(&drifted(BundleDrift {
            differing: vec![versions("core", "0.5.0", "0.5.1")],
            ..BundleDrift::default()
        }));
        assert!(plan.steps.iter().any(|step| step.kind == "init"));
        assert!(plan.steps.iter().all(|step| step.kind != "epoch_reset"));
    }

    #[test]
    fn an_identical_bundle_tree_still_plans_the_init_that_admits_unadmitted_commands() {
        // Nothing differs from the new tree, but core's commands have no
        // admission record: only an init writes it, and a node that starts
        // without one sets every command of the bundle aside.
        let mut facts = settled();
        facts.unadmitted_bundles = Ok(UnadmittedBundles {
            admitted_by_init: vec!["core".to_owned(), "standard".to_owned()],
            not_named: Vec::new(),
        });
        let plan = build_plan(&facts);
        let inits: Vec<_> = plan.steps.iter().filter(|s| s.kind == "init").collect();
        assert_eq!(inits.len(), 1, "{:?}", plan.steps);
        assert!(
            inits[0]
                .notes
                .iter()
                .any(|note| note.contains("core, standard")),
            "{:?}",
            inits[0].notes
        );
        // Admitted, the same node plans no init.
        assert!(
            build_plan(&settled())
                .steps
                .iter()
                .all(|step| step.kind != "init")
        );
        // A bundle whose command needs a capability the first holder lacks is a
        // finding that says what to do; no init can admit it, so it plans none.
        let mut unnamed = settled();
        unnamed.unadmitted_bundles = Ok(UnadmittedBundles {
            admitted_by_init: Vec::new(),
            not_named: vec![
                ryeos_node_runtime::bundle_admission::BundleNotAdmitted::capability_missing(
                    "extra".to_owned(),
                    "needs a capability".to_owned(),
                ),
            ],
        });
        let plan = build_plan(&unnamed);
        assert!(plan.steps.iter().all(|step| step.kind != "init"));
        assert!(
            plan.findings
                .iter()
                .any(|finding| finding.contains("`extra`") && finding.contains("bundle install")),
            "{:?}",
            plan.findings
        );
        // Records that cannot be read are a reason for the init too.
        let mut unreadable = settled();
        unreadable.unadmitted_bundles = Err("policy does not load".to_owned());
        assert!(
            build_plan(&unreadable)
                .steps
                .iter()
                .any(|step| step.kind == "init")
        );
    }

    #[test]
    fn steps_run_in_the_fixed_order() {
        let mut facts = settled();
        facts.running = true;
        facts.host_binding = HostBinding::Stale;
        facts.bundles = Health::NeedsReplacement {
            reason: "manifest unsigned".to_owned(),
        };
        facts.stored_epoch = Ok(Some(5));
        facts.restart_inhibited = true;
        let plan = build_plan(&facts);
        assert_eq!(
            kinds(&plan),
            [
                "stop",
                "host_retire",
                "host_setup",
                "init",
                "epoch_reset",
                "allow_restart",
                "doctor",
                "start"
            ]
        );
        assert!(plan.blockers.is_empty());
        let administrator: Vec<_> = plan
            .steps
            .iter()
            .filter(|step| step.administrator)
            .map(|step| step.kind)
            .collect();
        assert_eq!(administrator, ["host_retire", "host_setup"]);
        assert_eq!(
            plan.steps[0].argv,
            ["ryeos", "stop", "--app-root", "/srv/node"]
        );
    }

    #[test]
    fn a_stopped_node_has_no_stop_step() {
        let mut facts = settled();
        facts.stored_epoch = Ok(Some(5));
        let plan = build_plan(&facts);
        assert_eq!(kinds(&plan), ["epoch_reset", "doctor", "start"]);
        assert!(plan.steps[0].argv.join(" ").starts_with(
            "ryeos node reset execution-history --confirm --schema-cut-from 5 --schema-cut-to 7"
        ));
    }

    #[test]
    fn a_restart_inhibition_alone_is_not_an_upgrade() {
        let mut facts = settled();
        facts.restart_inhibited = true;
        assert!(build_plan(&facts).is_empty());
    }

    #[test]
    fn one_init_merges_every_detector_without_repeating_a_flag() {
        let mut facts = settled();
        facts.bundles = Health::NeedsReplacement {
            reason: "bad".to_owned(),
        };
        facts.policy = Health::NeedsReplacement {
            reason: "stale".to_owned(),
        };
        facts.new_substrate_digest = Ok(NEW_DIGEST.to_owned());
        let plan = build_plan(&facts);
        let inits: Vec<_> = plan.steps.iter().filter(|s| s.kind == "init").collect();
        assert_eq!(inits.len(), 1);
        let argv = &inits[0].argv;
        let flags: Vec<_> = argv.iter().filter(|a| a.starts_with("--")).collect();
        let mut unique = flags.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(flags.len(), unique.len(), "{argv:?}");
        assert_eq!(
            argv.join(" "),
            format!(
                "ryeos init --non-interactive --source /usr/share/ryeos --app-root /srv/node \
                 --node-profile standard --host-class local \
                 --replace-node-policy-generation --confirm-node-policy-generation-replacement \
                 --substrate-image-digest {NEW_DIGEST} --substrate-protocol 1 \
                 --replace-substrate-identity --confirm-substrate-identity-replacement"
            )
        );
        assert!(
            inits[0]
                .notes
                .iter()
                .any(|n| n.contains("bundles need replacement"))
        );
        assert!(
            inits[0]
                .notes
                .iter()
                .any(|n| n.contains("must be re-applied"))
        );
    }

    #[test]
    fn a_bundle_failure_alone_gives_the_plain_init() {
        let mut facts = settled();
        facts.bundles = Health::NeedsReplacement {
            reason: "bad".to_owned(),
        };
        let plan = build_plan(&facts);
        assert_eq!(
            plan.steps[0].argv.join(" "),
            "ryeos init --non-interactive --source /usr/share/ryeos --app-root /srv/node"
        );
    }

    #[test]
    fn a_policy_failure_without_a_recorded_profile_prints_missing() {
        let mut facts = settled();
        facts.policy = Health::NeedsReplacement {
            reason: "stale".to_owned(),
        };
        facts.recorded_substrate = Ok(RecordedSubstrate {
            node_profile: None,
            ..recorded()
        });
        let plan = build_plan(&facts);
        let init = &plan.steps[0];
        assert_eq!(init.missing, ["--node-profile"]);
        assert!(init.argv.join(" ").contains("--node-profile MISSING"));
    }

    #[test]
    fn host_flags_win_and_a_current_binding_fills_the_rest() {
        let flags = HostValues {
            node_processes: Some(64),
            ..HostValues::default()
        };
        let resolved = resolve_host_values(
            &flags,
            &HostBinding::Current {
                values: all_values(),
            },
        );
        assert_eq!(resolved.node_processes, Some(64));
        assert_eq!(resolved.node_memory_bytes, Some(8 << 30));
    }

    #[test]
    fn a_stale_binding_is_never_prefilled() {
        let flags = HostValues {
            node_memory_bytes: Some(1 << 30),
            ..HostValues::default()
        };
        for binding in [
            HostBinding::Stale,
            HostBinding::Absent,
            HostBinding::Unreadable {
                reason: "denied".to_owned(),
            },
        ] {
            let resolved = resolve_host_values(&flags, &binding);
            assert_eq!(resolved.node_memory_bytes, Some(1 << 30));
            assert_eq!(resolved.node_processes, None);
            assert_eq!(resolved.controller_reserve_bytes, None);
            assert_eq!(resolved.controller_oom_score_adj, None);
        }
    }

    #[test]
    fn host_setup_leaves_each_unsupplied_value_to_the_profile() {
        let mut facts = settled();
        facts.host_binding = HostBinding::Stale;
        facts.host_flags = HostValues {
            node_memory_bytes: Some(1024),
            node_processes: Some(8),
            ..HostValues::default()
        };
        let plan = build_plan(&facts);
        let setup = plan.steps.iter().find(|s| s.kind == "host_setup").unwrap();
        assert_eq!(
            setup.argv.join(" "),
            "ryeos node host setup --confirm --app-root /srv/node --node-memory-bytes 1024 \
             --node-processes 8"
        );
        assert!(setup.missing.is_empty(), "{:?}", setup.missing);
    }

    #[test]
    fn a_current_binding_adds_no_host_step() {
        let mut facts = settled();
        facts.host_binding = HostBinding::Current {
            values: all_values(),
        };
        facts.journal = JournalState::RestoreReady;
        facts.stored_epoch = Ok(Some(5));
        let plan = build_plan(&facts);
        assert_eq!(kinds(&plan), ["epoch_reset", "doctor", "start"]);
        assert!(
            plan.findings
                .iter()
                .any(|f| f.contains("host binding: current"))
        );
    }

    #[test]
    fn an_open_journal_and_an_epoch_downgrade_block_the_plan() {
        let mut facts = settled();
        facts.journal = JournalState::Open {
            phase: "installing".to_owned(),
        };
        facts.stored_epoch = Ok(Some(9));
        let plan = build_plan(&facts);
        let blocked: Vec<_> = plan.blockers.iter().map(|b| b.kind).collect();
        assert_eq!(
            blocked,
            ["host_upgrade_journal_open", "runtime_epoch_downgrade"]
        );
        assert!(plan.steps.is_empty());
        assert!(!plan.is_empty());
    }

    #[test]
    fn an_unreadable_new_substrate_blocks_the_plan() {
        let mut facts = settled();
        facts.new_substrate_digest = Err("no ryeosd".to_owned());
        let plan = build_plan(&facts);
        assert_eq!(plan.blockers[0].kind, "substrate_identity_unknown");
    }

    #[test]
    fn the_digest_is_stable_and_follows_every_step_value() {
        let mut facts = settled();
        facts.stored_epoch = Ok(Some(5));
        let plan = build_plan(&facts);
        let digest = plan_digest(&plan).unwrap();
        assert!(digest.starts_with("sha256:"));
        assert_eq!(digest.len(), "sha256:".len() + 64);
        assert_eq!(digest, plan_digest(&build_plan(&facts)).unwrap());

        let mut other_epoch = facts.clone();
        other_epoch.stored_epoch = Ok(Some(4));
        assert_ne!(digest, plan_digest(&build_plan(&other_epoch)).unwrap());

        let mut other_root = facts.clone();
        other_root.app_root = PathBuf::from("/srv/other");
        assert_ne!(digest, plan_digest(&build_plan(&other_root)).unwrap());

        let mut stale_a = facts.clone();
        stale_a.host_binding = HostBinding::Stale;
        let mut stale_b = stale_a.clone();
        stale_b.host_flags.node_processes = Some(9);
        assert_ne!(
            plan_digest(&build_plan(&stale_a)).unwrap(),
            plan_digest(&build_plan(&stale_b)).unwrap()
        );
    }

    #[test]
    fn the_printed_plan_ends_with_the_digest_and_the_apply_command() {
        let mut facts = settled();
        facts.stored_epoch = Ok(Some(5));
        facts.source_explicit = true;
        facts.host_flags.node_processes = Some(9);
        let plan = build_plan(&facts);
        let digest = plan_digest(&plan).unwrap();
        let lines = plan_lines(&plan, Some(&digest));
        let n = lines.len();
        assert_eq!(lines[n - 2], format!("plan digest: {digest}"));
        assert_eq!(
            lines[n - 1],
            format!(
                "apply with: ryeos node upgrade --app-root /srv/node --source /usr/share/ryeos \
                 --node-processes 9 --confirm {digest}"
            )
        );
    }

    fn step_of(kind: &'static str) -> Step {
        step(kind, "a step", vec!["ryeos".to_owned()])
    }

    fn plan_of(steps: Vec<Step>, blockers: Vec<Blocker>) -> Plan {
        let mut plan = build_plan(&settled());
        plan.steps = steps;
        plan.blockers = blockers;
        plan
    }

    #[test]
    fn restart_only_plans_need_no_upgrade() {
        assert_eq!(first_upgrade_finding(&build_plan(&settled())), None);
        let plan = plan_of(
            ["stop", "allow_restart", "doctor", "start"]
                .into_iter()
                .map(step_of)
                .collect(),
            Vec::new(),
        );
        assert_eq!(first_upgrade_finding(&plan), None);
        let mut inhibited = settled();
        inhibited.restart_inhibited = true;
        assert_eq!(first_upgrade_finding(&build_plan(&inhibited)), None);
    }

    #[test]
    fn a_node_changing_step_or_a_blocker_needs_an_upgrade() {
        for kind in ["host_retire", "host_setup", "init", "epoch_reset"] {
            let plan = plan_of(vec![step_of("stop"), step_of(kind)], Vec::new());
            assert!(first_upgrade_finding(&plan).is_some(), "{kind}");
        }
        let blocked = plan_of(
            Vec::new(),
            vec![Blocker {
                kind: "runtime_epoch_downgrade",
                detail: "too new".to_owned(),
            }],
        );
        let finding = first_upgrade_finding(&blocked).unwrap();
        assert_eq!(finding.title, "runtime_epoch_downgrade");
        assert_eq!(finding.reason, "too new");
    }

    #[test]
    fn the_refusal_names_the_first_finding_and_the_cure() {
        let mut facts = settled();
        facts.host_binding = HostBinding::Stale;
        facts.stored_epoch = Ok(Some(5));
        let plan = build_plan(&facts);
        let finding = first_upgrade_finding(&plan).unwrap();
        assert_eq!(finding.title, "retire the stale host association");
        assert!(finding.reason.starts_with("host binding:"), "{finding:?}");
        let refusal = upgrade_required_refusal(Path::new("/srv/node"), &finding);
        assert_eq!(refusal.code, "node_upgrade_required");
        assert!(refusal.detail.contains(&finding.summary()));
        assert!(
            refusal
                .detail
                .contains("ryeos node upgrade --app-root /srv/node --dry-run")
        );

        let mut epoch_only = settled();
        epoch_only.stored_epoch = Ok(Some(5));
        let finding = first_upgrade_finding(&build_plan(&epoch_only)).unwrap();
        assert!(finding.reason.starts_with("runtime epoch:"), "{finding:?}");
    }

    #[test]
    fn another_substrate_protocol_is_not_compared_to_the_native_digest() {
        let mut facts = settled();
        facts.recorded_substrate = Ok(RecordedSubstrate {
            protocol: ryeos_node::native_substrate::NATIVE_SUBSTRATE_PROTOCOL + 1,
            ..recorded()
        });
        facts.new_substrate_digest = Ok(NEW_DIGEST.to_owned());
        ignore_native_substrate_for_other_protocols(&mut facts);
        assert_eq!(first_upgrade_finding(&build_plan(&facts)), None);

        let mut native = settled();
        native.new_substrate_digest = Ok(NEW_DIGEST.to_owned());
        ignore_native_substrate_for_other_protocols(&mut native);
        assert!(first_upgrade_finding(&build_plan(&native)).is_some());
    }

    #[test]
    fn an_unreadable_epoch_is_a_failed_check_reported_first() {
        let mut facts = settled();
        facts.new_substrate_digest = Ok(NEW_DIGEST.to_owned());
        facts.stored_epoch = Err("short header".to_owned());
        let plan = build_plan(&facts);
        let finding = first_upgrade_finding(&plan).expect("a failed check is reported");
        assert!(finding.check_failed);
        assert_eq!(finding.title, "runtime_epoch_unreadable");
        assert_eq!(
            upgrade_required_refusal(Path::new("/srv/node"), &finding).code,
            CODE_CHECK_FAILED
        );
        assert_eq!(blocked_refusal(&plan).code, CODE_CHECK_FAILED);
    }

    fn kinds_of(steps: &[Step]) -> Vec<&'static str> {
        steps.iter().map(|step| step.kind).collect()
    }

    fn everything_allowed() -> ApplyFlags {
        ApplyFlags {
            reset_execution_history: true,
            replace_node_policy_generation: true,
            replace_substrate_identity: true,
        }
    }

    #[test]
    fn a_plan_starting_with_an_administrator_step_runs_nothing() {
        let mut facts = settled();
        facts.host_binding = HostBinding::Stale;
        facts.bundles = Health::NeedsReplacement {
            reason: "bad".to_owned(),
        };
        facts.stored_epoch = Ok(Some(5));
        let plan = build_plan(&facts);
        let (runnable, rest) = split_at_administrator(&plan);
        assert!(runnable.is_empty());
        assert_eq!(
            kinds_of(rest),
            [
                "host_retire",
                "host_setup",
                "init",
                "epoch_reset",
                "doctor",
                "start"
            ]
        );
    }

    #[test]
    fn init_then_reset_then_doctor_all_run() {
        let mut facts = settled();
        facts.bundles = Health::NeedsReplacement {
            reason: "bad".to_owned(),
        };
        facts.stored_epoch = Ok(Some(5));
        let plan = build_plan(&facts);
        let (runnable, rest) = split_at_administrator(&plan);
        assert!(rest.is_empty());
        let run: Vec<_> = runnable
            .iter()
            .filter(|step| runs_in_process(step.kind))
            .map(|step| step.kind)
            .collect();
        assert_eq!(run, ["init", "epoch_reset", "doctor"]);
        assert!(!runs_in_process("start"));
        assert!(!runs_in_process("stop"));
        assert!(apply_preconditions(&plan, everything_allowed()).is_ok());
    }

    #[test]
    fn the_apply_records_exactly_the_init_steps_the_plan_builder_makes_replace_the_policy() {
        let mut facts = settled();
        facts.policy = Health::NeedsReplacement {
            reason: "stale".to_owned(),
        };
        let replacing = build_plan(&facts);
        let init_steps: Vec<&Step> = replacing
            .steps
            .iter()
            .filter(|step| step.kind == "init")
            .collect();
        assert!(!init_steps.is_empty(), "{:?}", replacing.steps);
        assert!(
            init_steps
                .iter()
                .all(|step| step_replaces_policy_generation(step)),
            "{init_steps:?}"
        );

        let settled_plan = build_plan(&settled());
        assert!(
            !settled_plan
                .steps
                .iter()
                .any(step_replaces_policy_generation),
            "{:?}",
            settled_plan.steps
        );
    }

    #[test]
    fn a_stored_command_registration_policy_at_the_old_schema_plans_the_policy_replacement() {
        use ryeos_node_runtime::node_policy::NodePolicySection;
        use ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationPolicySection;
        // What the node's policy compile says of a stored section that still
        // carries the removed per-bundle list at the old schema: the typed
        // schema refusal, naming the section and both numbers, read before
        // the body.
        let context = ryeos_node_runtime::node_policy::NodePolicyContext {
            section: "command_registration".to_owned(),
            source_file: std::path::PathBuf::from("/policies/command_registration.yaml"),
            signer_fingerprint: String::new(),
        };
        let error = CommandRegistrationPolicySection
            .parse_record(
                &context,
                &json!({
                    "schema": 1,
                    "claim_rules": [],
                    "system_source_caps": [],
                    "bundle_source_caps": {"core": []}
                }),
            )
            .err()
            .expect("the old schema is refused");
        let reason = format!("{error:#}");
        assert!(
            reason.contains("`command_registration` node policy is stored at schema 1")
                && reason.contains("requires schema 2"),
            "{reason}"
        );
        let mut facts = settled();
        facts.policy = Health::NeedsReplacement { reason };
        let plan = build_plan(&facts);
        let init_steps: Vec<&Step> = plan
            .steps
            .iter()
            .filter(|step| step.kind == "init")
            .collect();
        assert!(!init_steps.is_empty(), "{:?}", plan.steps);
        assert!(
            init_steps
                .iter()
                .all(|step| step_replaces_policy_generation(step))
        );
        assert!(
            plan.findings
                .iter()
                .any(|finding| finding.contains("stored at schema 1")),
            "{:?}",
            plan.findings
        );
    }

    #[test]
    fn a_missing_destructive_flag_is_refused_and_named() {
        let mut facts = settled();
        facts.policy = Health::NeedsReplacement {
            reason: "stale".to_owned(),
        };
        facts.new_substrate_digest = Ok(NEW_DIGEST.to_owned());
        facts.stored_epoch = Ok(Some(5));
        let plan = build_plan(&facts);
        let refusal = apply_preconditions(&plan, ApplyFlags::default()).unwrap_err();
        assert_eq!(refusal.code, CODE_FLAG_REQUIRED);
        for flag in [
            "--reset-execution-history",
            "--replace-node-policy-generation",
            "--replace-substrate-identity",
        ] {
            assert!(refusal.detail.contains(flag), "{flag}: {}", refusal.detail);
        }
        assert!(
            refusal
                .detail
                .contains("discards the node's execution history")
        );

        let only_reset = ApplyFlags {
            reset_execution_history: true,
            ..ApplyFlags::default()
        };
        let refusal = apply_preconditions(&plan, only_reset).unwrap_err();
        assert!(!refusal.detail.contains("--reset-execution-history"));
        assert!(refusal.detail.contains("--replace-substrate-identity"));
        assert!(apply_preconditions(&plan, everything_allowed()).is_ok());
    }

    #[test]
    fn a_plan_without_destructive_steps_needs_no_flag() {
        let mut facts = settled();
        facts.bundles = Health::NeedsReplacement {
            reason: "bad".to_owned(),
        };
        let plan = build_plan(&facts);
        assert!(apply_preconditions(&plan, ApplyFlags::default()).is_ok());
    }

    #[test]
    fn a_blocked_plan_is_never_applied() {
        let mut facts = settled();
        facts.stored_epoch = Ok(Some(9));
        let plan = build_plan(&facts);
        let refusal = apply_preconditions(&plan, everything_allowed()).unwrap_err();
        assert_eq!(refusal.code, CODE_PLAN_BLOCKED);
    }

    #[test]
    fn a_running_node_is_refused_before_any_step() {
        let mut facts = settled();
        facts.running = true;
        facts.stored_epoch = Ok(Some(5));
        let plan = build_plan(&facts);
        let refusal = apply_preconditions(&plan, everything_allowed()).unwrap_err();
        assert_eq!(refusal.code, CODE_NODE_RUNNING);
    }

    #[test]
    fn a_runnable_step_with_a_missing_value_is_refused() {
        let mut facts = settled();
        facts.policy = Health::NeedsReplacement {
            reason: "stale".to_owned(),
        };
        facts.recorded_substrate = Ok(RecordedSubstrate {
            node_profile: None,
            ..recorded()
        });
        let plan = build_plan(&facts);
        let refusal = apply_preconditions(&plan, everything_allowed()).unwrap_err();
        assert_eq!(refusal.code, CODE_STEP_INCOMPLETE);
        assert!(refusal.detail.contains("--node-profile"));
    }

    #[test]
    fn a_policy_replacement_with_no_named_profile_is_blocked() {
        let mut facts = settled();
        facts.new_substrate_digest = Ok(NEW_DIGEST.to_owned());
        facts.recorded_substrate = Ok(RecordedSubstrate {
            node_profile: None,
            ..recorded()
        });
        facts.policy_sections = Ok(PolicySections::NoProfile);
        facts.shipped_profile_digest = Ok(None);
        let plan = build_plan(&facts);
        assert!(
            plan.blockers
                .iter()
                .any(|blocker| blocker.kind == "policy_profile_unnamed"),
            "{:?}",
            plan.blockers
        );
        assert_eq!(blocked_refusal(&plan).code, CODE_PLAN_BLOCKED);
    }

    #[test]
    fn paths_with_spaces_are_quoted_for_display() {
        assert_eq!(shell_word("/srv/my node"), "'/srv/my node'");
        assert_eq!(shell_word("/srv/node"), "/srv/node");
        assert_eq!(shell_word("it's"), "'it'\\''s'");
    }

    /// Facts for a node that needs the init, the epoch reset and the restart
    /// clearance, then the checks.
    fn three_changes() -> Facts {
        let mut facts = settled();
        facts.bundles = Health::NeedsReplacement {
            reason: "bad".to_owned(),
        };
        facts.stored_epoch = Ok(Some(5));
        facts.restart_inhibited = true;
        facts
    }

    #[test]
    fn residual_matches_compares_kind_and_command_of_the_suffix() {
        let plan = build_plan(&three_changes());
        assert_eq!(
            kinds(&plan),
            ["init", "epoch_reset", "allow_restart", "doctor", "start"]
        );
        for from in 0..plan.steps.len() {
            assert!(residual_matches(&plan.steps[from..], &plan.steps[from..]));
        }
        // A residual that starts later or earlier than the remainder differs.
        assert!(!residual_matches(&plan.steps[1..], &plan.steps[2..]));
        assert!(!residual_matches(&plan.steps[2..], &plan.steps[1..]));
        // The same kind with another command line differs.
        let mut other = plan.steps[1..].to_vec();
        other[0].argv.push("--extra".to_owned());
        assert!(!residual_matches(&plan.steps[1..], &other));
        // An empty residual stands for a remainder that only carries the node
        // to a running state, and for nothing that still changes it.
        assert!(residual_matches(&plan.steps[2..], &[]));
        assert!(!residual_matches(&plan.steps[1..], &[]));
        assert!(!residual_matches(&[], &plan.steps[4..]));
    }

    #[test]
    fn the_start_check_refuses_after_every_prefix_until_the_last_node_change() {
        let full = three_changes();
        let plan = build_plan(&full);
        assert!(first_upgrade_finding(&plan).is_some());

        // After init: the bundles verify again, the epoch is still old.
        let mut after_init = full.clone();
        after_init.bundles = Health::Sound;
        let residual = build_plan(&after_init);
        assert_eq!(
            kinds(&residual),
            ["epoch_reset", "allow_restart", "doctor", "start"]
        );
        assert!(residual_matches(&plan.steps[1..], &residual.steps));
        assert!(first_upgrade_finding(&residual).is_some());

        // After the epoch reset the last node-changing step has run: the
        // start check passes while the remaining steps only clear the
        // inhibition and check the node.
        let mut after_reset = after_init.clone();
        after_reset.stored_epoch = Ok(Some(7));
        let residual = build_plan(&after_reset);
        assert!(residual.steps.is_empty());
        assert!(residual_matches(&plan.steps[2..], &residual.steps));
        assert!(first_upgrade_finding(&residual).is_none());
    }
    fn identity(
        version: &str,
        digest: &str,
    ) -> ryeos_engine::plan_builder::SignedBundleManifestIdentity {
        ryeos_engine::plan_builder::SignedBundleManifestIdentity {
            name: "core".to_owned(),
            version: version.to_owned(),
            body_digest: digest.to_owned(),
            signer_fingerprint: "fp".to_owned(),
            provides_kinds: Vec::new(),
            requires_kinds: Vec::new(),
            uses_kinds: Vec::new(),
            owns_namespaces: Vec::new(),
        }
    }

    fn versions(name: &str, installed: &str, source: &str) -> BundleVersions {
        BundleVersions {
            name: name.to_owned(),
            installed: installed.to_owned(),
            source: source.to_owned(),
        }
    }

    fn drifted(drift: BundleDrift) -> Facts {
        let mut facts = settled();
        facts.bundle_drift = Ok(drift);
        facts
    }

    #[test]
    fn bundles_are_related_by_identity_and_comparable_version() {
        let installed = identity("0.5.1", "a");
        assert_eq!(
            relate_bundle(&installed, &identity("0.5.1", "a")),
            BundleRelation::Same
        );
        assert_eq!(
            relate_bundle(&installed, &identity("0.5.2", "b")),
            BundleRelation::Differs
        );
        // Same version, other bytes: a re-signed or rebuilt bundle differs.
        assert_eq!(
            relate_bundle(&installed, &identity("0.5.1", "b")),
            BundleRelation::Differs
        );
        assert_eq!(
            relate_bundle(&installed, &identity("0.5.0", "b")),
            BundleRelation::Older
        );
        assert_eq!(
            relate_bundle(&identity("0.10.0", "a"), &identity("0.9.0", "b")),
            BundleRelation::Older
        );
        // A version that is not comparable is never judged older.
        assert_eq!(
            relate_bundle(&installed, &identity("nightly", "b")),
            BundleRelation::Differs
        );
    }

    #[test]
    fn a_differing_bundle_plans_the_init_with_a_note() {
        let plan = build_plan(&drifted(BundleDrift {
            differing: vec![versions("core", "0.5.0", "0.5.1")],
            ..BundleDrift::default()
        }));
        assert!(plan.blockers.is_empty());
        assert_eq!(kinds(&plan), ["init", "doctor", "start"]);
        assert_eq!(
            plan.steps[0].argv.join(" "),
            "ryeos init --non-interactive --source /usr/share/ryeos --app-root /srv/node"
        );
        assert!(
            plan.steps[0]
                .notes
                .iter()
                .any(|note| note.contains("core 0.5.0 -> 0.5.1"))
        );
        let finding = first_upgrade_finding(&plan).unwrap();
        assert!(
            finding.reason.starts_with("installed bundles: differ"),
            "{finding:?}"
        );
    }

    #[test]
    fn an_older_source_blocks_and_plans_no_replacement() {
        let plan = build_plan(&drifted(BundleDrift {
            older: vec![versions("core", "0.5.1", "0.5.0")],
            ..BundleDrift::default()
        }));
        assert_eq!(plan.blockers.len(), 1);
        assert_eq!(plan.blockers[0].kind, "upgrade_source_older");
        for text in ["core", "0.5.1", "0.5.0"] {
            assert!(plan.blockers[0].detail.contains(text), "{text}");
        }
        assert!(plan.steps.is_empty());
        assert_eq!(blocked_refusal(&plan).code, CODE_PLAN_BLOCKED);

        // Another bundle that differs is not planned while one is older.
        let plan = build_plan(&drifted(BundleDrift {
            older: vec![versions("core", "0.5.1", "0.5.0")],
            differing: vec![versions("standard", "0.5.0", "0.5.1")],
            ..BundleDrift::default()
        }));
        assert!(plan.steps.is_empty());
    }

    #[test]
    fn an_unverified_source_blocks_by_name_and_is_never_planned() {
        let plan = build_plan(&drifted(BundleDrift {
            unverified: vec![("core".to_owned(), "unsigned".to_owned())],
            ..BundleDrift::default()
        }));
        assert_eq!(plan.blockers[0].kind, "upgrade_source_unverified");
        assert!(plan.blockers[0].detail.contains("`core`"));
        assert!(plan.steps.is_empty());
    }

    #[test]
    fn bundles_present_on_one_side_only_are_findings() {
        let plan = build_plan(&drifted(BundleDrift {
            source_only: vec!["scheduling".to_owned()],
            installed_only: vec!["extra".to_owned()],
            ..BundleDrift::default()
        }));
        assert!(plan.is_empty());
        assert!(
            plan.findings
                .iter()
                .any(|f| f.contains("not installed: scheduling"))
        );
        assert!(
            plan.findings
                .iter()
                .any(|f| f.contains("not in the new tree: extra"))
        );
    }

    #[test]
    fn a_bundle_failure_and_a_bundle_difference_share_one_init() {
        let mut facts = drifted(BundleDrift {
            differing: vec![versions("core", "0.5.0", "0.5.1")],
            ..BundleDrift::default()
        });
        facts.bundles = Health::NeedsReplacement {
            reason: "bad".to_owned(),
        };
        facts.profile_drift = changed_profile();
        let plan = build_plan(&facts);
        let inits: Vec<_> = plan.steps.iter().filter(|s| s.kind == "init").collect();
        assert_eq!(inits.len(), 1);
        let flags: Vec<_> = inits[0]
            .argv
            .iter()
            .filter(|a| a.starts_with("--"))
            .collect();
        let mut unique = flags.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(flags.len(), unique.len(), "{:?}", inits[0].argv);
        assert!(
            inits[0]
                .notes
                .iter()
                .any(|n| n.contains("bundles need replacement"))
        );
        assert!(
            inits[0]
                .notes
                .iter()
                .any(|n| n.contains("bundles differ from"))
        );
    }

    fn changed_profile() -> ProfileDrift {
        ProfileDrift::Changed {
            node_profile: "standard".to_owned(),
            recorded_digest: OLD_DIGEST.to_owned(),
            shipped_digest: NEW_DIGEST.to_owned(),
        }
    }

    fn listed(sections: Vec<OwnSection>, operator_record: bool) -> Observed<PolicySections> {
        Ok(PolicySections::Listed {
            operator_record,
            own_sections: sections,
        })
    }

    #[test]
    fn the_start_check_ignores_both_drift_detectors() {
        let mut facts = drifted(BundleDrift {
            differing: vec![versions("core", "0.5.0", "0.5.1")],
            older: vec![versions("standard", "0.5.1", "0.5.0")],
            unverified: vec![("web".to_owned(), "unsigned".to_owned())],
            ..BundleDrift::default()
        });
        facts.profile_drift = changed_profile();
        assert!(first_upgrade_finding(&build_plan(&facts)).is_some());
        neutralise_drift(&mut facts);
        assert!(build_plan(&facts).is_empty());
        assert_eq!(first_upgrade_finding(&build_plan(&facts)), None);

        let mut invalid = settled();
        invalid.profile_drift = ProfileDrift::Invalid {
            reason: "bad signature".to_owned(),
        };
        neutralise_drift(&mut invalid);
        // The record read needs no comparison, so start still refuses it.
        let finding = first_upgrade_finding(&build_plan(&invalid)).unwrap();
        assert!(finding.check_failed);
        assert_eq!(finding.title, "profile_identity_invalid");
        assert_eq!(
            upgrade_required_refusal(Path::new("/srv/node"), &finding).code,
            CODE_CHECK_FAILED
        );

        let mut absent = settled();
        absent.profile_drift = ProfileDrift::NotChecked {
            reason: "profile digest not recorded".to_owned(),
        };
        neutralise_drift(&mut absent);
        assert_eq!(first_upgrade_finding(&build_plan(&absent)), None);
    }

    #[test]
    fn an_unrecorded_profile_is_a_not_checked_finding_only() {
        let mut facts = settled();
        facts.profile_drift = ProfileDrift::NotChecked {
            reason: "profile digest not recorded".to_owned(),
        };
        let plan = build_plan(&facts);
        assert!(plan.is_empty());
        assert!(
            plan.findings
                .iter()
                .any(|f| f == "not checked: policy profile (profile digest not recorded)")
        );
    }

    #[test]
    fn an_invalid_profile_record_is_a_failed_check() {
        let mut facts = settled();
        facts.profile_drift = ProfileDrift::Invalid {
            reason: "signature does not verify".to_owned(),
        };
        let plan = build_plan(&facts);
        assert_eq!(plan.blockers[0].kind, "profile_identity_invalid");
        assert!(plan.steps.is_empty());
        assert_eq!(blocked_refusal(&plan).code, CODE_CHECK_FAILED);
        let finding = first_upgrade_finding(&plan).unwrap();
        assert!(finding.check_failed);
        assert_eq!(
            upgrade_required_refusal(Path::new("/srv/node"), &finding).code,
            CODE_CHECK_FAILED
        );
    }

    #[test]
    fn a_changed_shipped_profile_plans_the_policy_replacement() {
        let mut facts = settled();
        facts.profile_drift = changed_profile();
        facts.policy_sections = listed(
            vec![
                OwnSection {
                    name: "external_content".to_owned(),
                    difference: SectionDifference::DiffersFromProfile,
                    judgement: Judgement::NotJudged,
                    unparsed: false,
                    node_value: "{\"a\":2}".to_owned(),
                    shipped_value: Some("{\"a\":1}".to_owned()),
                    node_body: json!({"a": 2}),
                    shipped_body: Some(json!({"a": 1})),
                    applied_by_operator: Some(true),
                },
                OwnSection {
                    name: "extra".to_owned(),
                    difference: SectionDifference::NotInProfile,
                    judgement: Judgement::NotJudged,
                    unparsed: false,
                    node_value: "{\"a\":3}".to_owned(),
                    shipped_value: None,
                    node_body: json!({"a": 3}),
                    shipped_body: None,
                    applied_by_operator: None,
                },
            ],
            true,
        );
        facts.section_choices.keep = ["external_content".to_owned(), "extra".to_owned()].into();
        let plan = build_plan(&facts);
        assert!(plan.blockers.is_empty());
        assert_eq!(kinds(&plan), ["init", "doctor", "start"]);
        assert_eq!(
            plan.steps[0].argv.join(" "),
            "ryeos init --non-interactive --source /usr/share/ryeos --app-root /srv/node \
             --node-profile standard --host-class local \
             --replace-node-policy-generation --confirm-node-policy-generation-replacement \
             --keep-section external_content --keep-section extra"
        );
        let notes = plan.steps[0].notes.join("\n");
        assert!(notes.contains(
            "external_content (differs from the profile; applied by the operator; differs, not judged for widening; node value: {\"a\":2}; shipped value: {\"a\":1})"
        ));
        assert!(notes.contains(
            "extra (not in the profile; origin not recorded; not judged for widening; node value: {\"a\":3}; shipped value: none, the profile has no such section)"
        ));
        assert!(notes.contains("sections without a judge first"));
        assert_eq!(
            apply_preconditions(&plan, ApplyFlags::default())
                .unwrap_err()
                .code,
            CODE_FLAG_REQUIRED
        );
        assert!(apply_preconditions(&plan, everything_allowed()).is_ok());
    }

    #[test]
    fn an_unchanged_shipped_profile_adds_nothing() {
        let mut facts = settled();
        facts.profile_drift = ProfileDrift::Unchanged;
        let plan = build_plan(&facts);
        assert!(plan.is_empty());
        assert!(
            plan.findings
                .iter()
                .any(|f| f.starts_with("policy profile: the shipped profile is unchanged"))
        );
    }

    #[test]
    fn own_sections_are_the_ones_the_profile_does_not_carry_as_held() {
        use std::collections::{BTreeMap, BTreeSet};
        let installed: BTreeMap<String, serde_json::Value> = [
            ("same", json!({"a": 1})),
            ("changed", json!({"a": 2})),
            ("extra", json!({"a": 3})),
        ]
        .into_iter()
        .map(|(name, body)| (name.to_owned(), body))
        .collect();
        let shipped: BTreeMap<String, serde_json::Value> = [
            ("same", json!({"a": 1})),
            ("changed", json!({"a": 1})),
            ("new", json!({"a": 9})),
        ]
        .into_iter()
        .map(|(name, body)| (name.to_owned(), body))
        .collect();
        let applied: BTreeSet<String> = ["changed".to_owned()].into();
        let found = own_sections(&installed, Some(&applied), &shipped);
        assert_eq!(
            found,
            [
                OwnSection {
                    name: "changed".to_owned(),
                    difference: SectionDifference::DiffersFromProfile,
                    judgement: Judgement::NotJudged,
                    unparsed: false,
                    node_value: "{\"a\":2}".to_owned(),
                    shipped_value: Some("{\"a\":1}".to_owned()),
                    node_body: json!({"a": 2}),
                    shipped_body: Some(json!({"a": 1})),
                    applied_by_operator: Some(true),
                },
                OwnSection {
                    name: "extra".to_owned(),
                    difference: SectionDifference::NotInProfile,
                    judgement: Judgement::NotJudged,
                    unparsed: false,
                    node_value: "{\"a\":3}".to_owned(),
                    shipped_value: None,
                    node_body: json!({"a": 3}),
                    shipped_body: None,
                    applied_by_operator: Some(false),
                },
                OwnSection {
                    name: "new".to_owned(),
                    difference: SectionDifference::NewInRelease,
                    judgement: Judgement::NotJudged,
                    unparsed: false,
                    node_value: "absent".to_owned(),
                    shipped_value: Some("{\"a\":9}".to_owned()),
                    node_body: serde_json::Value::Null,
                    shipped_body: Some(json!({"a": 9})),
                    applied_by_operator: None,
                },
            ]
        );
        assert!(
            own_sections(&installed, None, &shipped)
                .iter()
                .filter(|section| section.difference != SectionDifference::NewInRelease)
                .all(|section| section.applied_by_operator.is_none())
        );
    }

    fn section(name: &str, judgement: Judgement, applied_by_operator: Option<bool>) -> OwnSection {
        OwnSection {
            name: name.to_owned(),
            difference: SectionDifference::DiffersFromProfile,
            judgement,
            unparsed: false,
            node_value: "{\"n\":1}".to_owned(),
            shipped_value: Some("{\"s\":1}".to_owned()),
            node_body: json!({"n": 1}),
            shipped_body: Some(json!({"s": 1})),
            applied_by_operator,
        }
    }

    #[test]
    fn only_a_reset_operator_section_is_recorded_as_not_reapplied() {
        use ryeos_node::unreapplied_sections::section_value_digest;
        let sections = vec![
            section("reset_one", Judgement::NotWider, Some(true)),
            section("kept_one", Judgement::NotWider, Some(true)),
            section("carried_one", Judgement::NotWider, Some(true)),
            section("retaken_one", Judgement::NotWider, Some(false)),
            section("unrecorded_one", Judgement::NotWider, None),
        ];
        let choices = SectionChoices {
            keep: ["kept_one".to_owned()].into(),
            reset: [
                "reset_one".to_owned(),
                "retaken_one".to_owned(),
                "unrecorded_one".to_owned(),
            ]
            .into(),
        };
        let entries = not_reapplied_entries(&sections, &choices).unwrap();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].section, "reset_one");
        assert_eq!(
            entries[0].operator_digest,
            section_value_digest(&json!({"n": 1})).unwrap()
        );
        assert_eq!(
            entries[0].shipped_digest,
            Some(section_value_digest(&json!({"s": 1})).unwrap())
        );
    }

    #[test]
    fn a_dropped_operator_section_is_recorded_with_no_shipped_digest() {
        let mut dropped = section("dropped", Judgement::NotJudged, Some(true));
        dropped.difference = SectionDifference::NotInProfile;
        dropped.shipped_value = None;
        dropped.shipped_body = None;
        let choices = SectionChoices {
            keep: Default::default(),
            reset: ["dropped".to_owned()].into(),
        };
        let entries = not_reapplied_entries(&[dropped], &choices).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].shipped_digest, None);
    }

    fn with_sections(sections: Vec<OwnSection>, operator_record: bool) -> Facts {
        let mut facts = settled();
        facts.profile_drift = changed_profile();
        facts.policy_sections = listed(sections, operator_record);
        facts
    }

    #[test]
    fn an_unjudged_changed_section_refuses_until_it_is_named() {
        let mut facts = with_sections(
            vec![section("isolation", Judgement::NotJudged, Some(true))],
            true,
        );
        let plan = build_plan(&facts);
        assert_eq!(plan.section_choices_needed, ["isolation"]);
        let refusal = apply_preconditions(&plan, everything_allowed()).unwrap_err();
        assert_eq!(refusal.code, CODE_SECTION_CHOICE_REQUIRED);
        assert!(refusal.detail.contains("isolation"));
        let digest = plan_digest(&plan).unwrap();

        facts.section_choices.keep.insert("isolation".to_owned());
        let kept = build_plan(&facts);
        assert!(kept.section_choices_needed.is_empty());
        assert!(apply_preconditions(&kept, everything_allowed()).is_ok());
        assert!(
            kept.steps[0]
                .argv
                .join(" ")
                .ends_with("--keep-section isolation")
        );
        assert_ne!(plan_digest(&kept).unwrap(), digest);
        assert!(
            kept.apply_flags
                .join(" ")
                .contains("--keep-section isolation")
        );

        let mut reset = settled();
        reset.profile_drift = facts.profile_drift.clone();
        reset.policy_sections = facts.policy_sections.clone();
        reset.section_choices.reset.insert("isolation".to_owned());
        let reset = build_plan(&reset);
        assert!(apply_preconditions(&reset, everything_allowed()).is_ok());
        assert!(
            reset.steps[0]
                .argv
                .join(" ")
                .ends_with("--reset-section isolation")
        );
    }

    #[test]
    fn only_a_not_wider_section_defaults_without_a_choice() {
        let plan = build_plan(&with_sections(
            vec![
                section("launch_trust", Judgement::Wider, Some(true)),
                section("command_registration", Judgement::NotWider, Some(true)),
                section("isolation", Judgement::NotJudged, Some(false)),
            ],
            true,
        ));
        // The retaken `isolation` section has no judge, so it needs a choice too.
        assert_eq!(plan.section_choices_needed, ["isolation", "launch_trust"]);
        let notes = plan.steps[0].notes.join("\n");
        assert!(notes.contains("launch_trust (differs from the profile; applied by the operator; WIDER than the shipped profile; node value: {\"n\":1}; shipped value: {\"s\":1})"));
        assert!(notes.contains(
            "command_registration (differs from the profile; applied by the operator; not wider;"
        ));
        // Sections without a judge are listed first, then the wider ones.
        assert!(notes.find("isolation").unwrap() < notes.find("launch_trust").unwrap());
        assert!(notes.find("launch_trust").unwrap() < notes.find("command_registration").unwrap());
    }

    #[test]
    fn a_generation_without_an_operator_record_needs_a_choice_for_each_difference() {
        let facts = with_sections(
            vec![section("launch_trust", Judgement::NotWider, None)],
            false,
        );
        let plan = build_plan(&facts);
        assert_eq!(plan.section_choices_needed, ["launch_trust"]);
        let mut chosen = facts;
        chosen
            .section_choices
            .reset
            .insert("launch_trust".to_owned());
        assert!(build_plan(&chosen).section_choices_needed.is_empty());
    }

    /// A node with no profile record whose substrate changed, so the policy
    /// replacement is planned for that reason alone.
    fn substrate_replacement(sections: Vec<OwnSection>, operator_record: bool) -> Facts {
        let mut facts = settled();
        facts.profile_drift = ProfileDrift::NotChecked {
            reason: "profile digest not recorded".to_owned(),
        };
        facts.new_substrate_digest = Ok(NEW_DIGEST.to_owned());
        facts.policy_sections = listed(sections, operator_record);
        facts
    }

    #[test]
    fn a_substrate_replacement_without_a_profile_record_still_needs_a_choice_for_a_retaken_section()
    {
        let mut facts = substrate_replacement(
            vec![section("isolation", Judgement::NotJudged, Some(false))],
            true,
        );
        let plan = build_plan(&facts);
        assert_eq!(plan.section_choices_needed, ["isolation"]);
        let refusal = apply_preconditions(&plan, everything_allowed()).unwrap_err();
        assert_eq!(refusal.code, CODE_SECTION_CHOICE_REQUIRED);
        assert!(refusal.detail.contains("isolation"));
        facts.section_choices.reset.insert("isolation".to_owned());
        let named = build_plan(&facts);
        assert!(named.section_choices_needed.is_empty());
        assert!(apply_preconditions(&named, everything_allowed()).is_ok());
    }

    #[test]
    fn a_substrate_replacement_without_a_profile_record_and_no_operator_record_needs_a_choice() {
        let plan = build_plan(&substrate_replacement(
            vec![section("isolation", Judgement::NotWider, None)],
            false,
        ));
        assert_eq!(plan.section_choices_needed, ["isolation"]);
    }

    #[test]
    fn a_substrate_replacement_carrying_a_not_wider_section_needs_no_choice() {
        let plan = build_plan(&substrate_replacement(
            vec![section("isolation", Judgement::NotWider, Some(true))],
            true,
        ));
        assert!(plan.section_choices_needed.is_empty());
        assert!(apply_preconditions(&plan, everything_allowed()).is_ok());
    }

    #[test]
    fn a_generation_unreadable_even_meaning_blind_is_a_failed_check() {
        let mut facts = substrate_replacement(Vec::new(), true);
        facts.policy_sections = Ok(PolicySections::GenerationUnreadable {
            reason: "unsigned".to_owned(),
        });
        let plan = build_plan(&facts);
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.kind == "policy_generation_unreadable")
        );
        assert_eq!(blocked_refusal(&plan).code, CODE_CHECK_FAILED);

        // The same holds when the strict reader already refuses the
        // generation: only a meaning-blind read lets the replacement list it.
        facts.policy = Health::NeedsReplacement {
            reason: "unsigned".to_owned(),
        };
        let plan = build_plan(&facts);
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.kind == "policy_generation_unreadable")
        );
        assert_eq!(blocked_refusal(&plan).code, CODE_CHECK_FAILED);
    }

    #[test]
    fn a_generation_the_strict_reader_refuses_still_asks_for_a_section_choice() {
        let mut facts = with_sections(
            vec![section("isolation", Judgement::NotJudged, Some(false))],
            true,
        );
        facts.policy = Health::NeedsReplacement {
            reason: "section schema stale".to_owned(),
        };
        let plan = build_plan(&facts);
        assert_eq!(plan.section_choices_needed, ["isolation"]);
        let refusal = apply_preconditions(&plan, everything_allowed()).unwrap_err();
        assert_eq!(refusal.code, CODE_SECTION_CHOICE_REQUIRED);
        facts.section_choices.reset.insert("isolation".to_owned());
        let named = build_plan(&facts);
        assert!(apply_preconditions(&named, everything_allowed()).is_ok());
    }

    #[test]
    fn an_unverified_profile_blocks_once_however_many_facts_say_so() {
        let mut facts = settled();
        facts.new_substrate_digest = Ok(NEW_DIGEST.to_owned());
        facts.policy_sections = Err("signature does not verify".to_owned());
        facts.shipped_profile_digest = Ok(Some("sha256:profile-a".to_owned()));
        let plan = build_plan(&facts);
        let count = |facts: &Facts| {
            build_plan(facts)
                .blockers
                .iter()
                .filter(|b| b.kind == "upgrade_source_unverified")
                .count()
        };
        assert_eq!(count(&facts), 1);
        facts.shipped_profile_digest = Err("signature does not verify".to_owned());
        assert_eq!(count(&facts), 1);
        assert_eq!(blocked_refusal(&plan).code, CODE_PLAN_BLOCKED);
    }

    #[test]
    fn a_section_named_to_keep_and_to_reset_blocks_the_plan() {
        let mut facts = with_sections(Vec::new(), true);
        facts.section_choices.keep.insert("isolation".to_owned());
        facts.section_choices.reset.insert("isolation".to_owned());
        let plan = build_plan(&facts);
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.kind == "upgrade_section_choice_conflict")
        );
    }

    #[test]
    fn an_unverifiable_shipped_profile_blocks_but_an_absent_record_does_not() {
        let mut facts = settled();
        facts.profile_drift = ProfileDrift::SourceUnverified {
            reason: "signature does not verify".to_owned(),
        };
        let plan = build_plan(&facts);
        assert_eq!(plan.blockers[0].kind, "upgrade_source_unverified");
        assert_eq!(blocked_refusal(&plan).code, CODE_PLAN_BLOCKED);
        assert!(plan.steps.is_empty());
    }

    #[test]
    fn new_installs_are_listed_and_an_unverifiable_one_blocks() {
        let mut facts = drifted(BundleDrift {
            differing: vec![versions("core", "0.5.0", "0.5.1")],
            source_only: vec!["scheduling".to_owned(), "extra".to_owned()],
            profile_bundles: Some(vec!["core".to_owned(), "scheduling".to_owned()]),
            ..BundleDrift::default()
        });
        // Without a policy replacement the init installs every bundle.
        let plan = build_plan(&facts);
        assert!(
            plan.steps[0]
                .notes
                .iter()
                .any(|n| n == "new installs: scheduling, extra")
        );
        // With the profile carried, only its bundles are installed.
        facts.profile_drift = changed_profile();
        let plan = build_plan(&facts);
        assert!(
            plan.steps[0]
                .notes
                .iter()
                .any(|n| n == "new installs: scheduling")
        );

        if let Ok(drift) = &mut facts.bundle_drift {
            drift.source_only_unverified = vec![("extra".to_owned(), "unsigned".to_owned())];
        }
        // `extra` is outside the profile the init carries: not installed, no block.
        assert!(build_plan(&facts).blockers.is_empty());
        if let Ok(drift) = &mut facts.bundle_drift {
            drift.source_only_unverified = vec![("scheduling".to_owned(), "unsigned".to_owned())];
        }
        let plan = build_plan(&facts);
        assert_eq!(plan.blockers[0].kind, "upgrade_source_unverified");
        assert!(plan.blockers[0].detail.contains("`scheduling`"));
    }

    fn launch_trust_body(admit: serde_json::Value) -> serde_json::Value {
        json!({"schema": 1, "admit": admit})
    }

    fn one_section(
        name: &str,
        node: serde_json::Value,
        shipped: Option<serde_json::Value>,
        applied: bool,
    ) -> Vec<OwnSection> {
        let installed = [(name.to_owned(), node)].into_iter().collect();
        let shipped = shipped
            .map(|body| [(name.to_owned(), body)].into_iter().collect())
            .unwrap_or_default();
        let applied: BTreeSet<String> = if applied {
            [name.to_owned()].into()
        } else {
            BTreeSet::new()
        };
        own_sections(&installed, Some(&applied), &shipped)
    }

    #[test]
    fn a_retaken_unjudged_section_refuses_until_it_is_named() {
        let mut facts = with_sections(
            vec![section("isolation", Judgement::NotJudged, Some(false))],
            true,
        );
        let plan = build_plan(&facts);
        assert_eq!(plan.section_choices_needed, ["isolation"]);
        let refusal = apply_preconditions(&plan, everything_allowed()).unwrap_err();
        assert_eq!(refusal.code, CODE_SECTION_CHOICE_REQUIRED);
        facts.section_choices.reset.insert("isolation".to_owned());
        assert!(apply_preconditions(&build_plan(&facts), everything_allowed()).is_ok());
    }

    #[test]
    fn a_dropped_retaken_section_refuses_until_it_is_named() {
        let sections = one_section("isolation", json!({"a": 1}), None, false);
        assert_eq!(sections[0].difference, SectionDifference::NotInProfile);
        assert_eq!(sections[0].judgement, Judgement::NotJudged);
        assert_eq!(sections[0].shipped_value, None);
        let plan = build_plan(&with_sections(sections, true));
        assert_eq!(plan.section_choices_needed, ["isolation"]);
    }

    #[test]
    fn a_shipped_admit_added_to_a_retaken_section_is_wider_and_refuses() {
        let node = launch_trust_body(json!({"tool": ["untrusted_project"]}));
        let shipped = launch_trust_body(json!({
            "tool": ["untrusted_project"],
            "knowledge": ["untrusted_project"]
        }));
        let sections = one_section("launch_trust", node, Some(shipped), false);
        assert_eq!(sections[0].judgement, Judgement::Wider);
        assert!(
            sections[0]
                .verdict_text()
                .contains("shipped value is WIDER")
        );
        let mut facts = with_sections(sections, true);
        let plan = build_plan(&facts);
        assert_eq!(plan.section_choices_needed, ["launch_trust"]);
        assert_eq!(
            apply_preconditions(&plan, everything_allowed())
                .unwrap_err()
                .code,
            CODE_SECTION_CHOICE_REQUIRED
        );
        facts.section_choices.keep.insert("launch_trust".to_owned());
        assert!(apply_preconditions(&build_plan(&facts), everything_allowed()).is_ok());
    }

    #[test]
    fn a_shipped_admit_removed_from_a_retaken_section_needs_no_choice() {
        let node = launch_trust_body(json!({
            "tool": ["untrusted_project"],
            "knowledge": ["untrusted_project"]
        }));
        let shipped = launch_trust_body(json!({"tool": ["untrusted_project"]}));
        let sections = one_section("launch_trust", node.clone(), Some(shipped.clone()), false);
        assert_eq!(sections[0].judgement, Judgement::NotWider);
        let plan = build_plan(&with_sections(sections, true));
        assert!(plan.section_choices_needed.is_empty());
        assert!(apply_preconditions(&plan, everything_allowed()).is_ok());

        // The same pair on a carried section is judged the other way round.
        let carried = one_section("launch_trust", node, Some(shipped), true);
        assert_eq!(carried[0].judgement, Judgement::Wider);
    }

    #[test]
    fn an_unparseable_judged_body_is_wider_needs_a_choice_and_says_it_was_not_judged() {
        let sections = one_section(
            "launch_trust",
            json!({"schema": 1}),
            Some(launch_trust_body(json!({}))),
            true,
        );
        assert_eq!(sections[0].judgement, Judgement::Wider);
        assert!(sections[0].unparsed);
        assert_eq!(
            sections[0].verdict_text(),
            "could not be judged: the body does not parse"
        );
        let mut facts = with_sections(sections, true);
        let plan = build_plan(&facts);
        assert_eq!(plan.section_choices_needed, ["launch_trust"]);
        assert!(
            plan.steps[0]
                .notes
                .join("\n")
                .contains("could not be judged: the body does not parse")
        );
        facts.section_choices.keep.insert("launch_trust".to_owned());
        assert!(build_plan(&facts).section_choices_needed.is_empty());

        // A body that parses is judged and says so.
        let parsed = one_section(
            "launch_trust",
            launch_trust_body(json!({})),
            Some(launch_trust_body(json!({}))),
            true,
        );
        assert!(parsed.is_empty());
    }

    fn only_in_profile(name: &str, shipped: serde_json::Value) -> Vec<OwnSection> {
        own_sections(
            &std::collections::BTreeMap::new(),
            Some(&BTreeSet::new()),
            &[(name.to_owned(), shipped)].into_iter().collect(),
        )
    }

    #[test]
    fn a_new_unjudged_section_refuses_until_it_is_reset_and_cannot_be_kept() {
        let sections = only_in_profile("isolation", json!({"a": 1}));
        assert_eq!(sections[0].difference, SectionDifference::NewInRelease);
        assert_eq!(sections[0].judgement, Judgement::NotJudged);
        assert_eq!(sections[0].node_value, "absent");
        assert_eq!(sections[0].shipped_value.as_deref(), Some("{\"a\":1}"));
        let mut facts = with_sections(sections, true);
        let plan = build_plan(&facts);
        assert_eq!(plan.section_choices_needed, ["isolation"]);
        assert!(
            plan.steps[0].notes.join("\n").contains(
                "isolation (new in this release, taken from the profile; not judged for widening; node value: absent; shipped value: {\"a\":1})"
            )
        );
        assert_eq!(
            apply_preconditions(&plan, everything_allowed())
                .unwrap_err()
                .code,
            CODE_SECTION_CHOICE_REQUIRED
        );

        facts.section_choices.reset.insert("isolation".to_owned());
        let named = build_plan(&facts);
        assert!(named.section_choices_needed.is_empty());
        assert!(named.blockers.is_empty());
        assert!(
            named.steps[0]
                .argv
                .join(" ")
                .ends_with("--reset-section isolation")
        );
        assert!(apply_preconditions(&named, everything_allowed()).is_ok());

        facts.section_choices.reset.clear();
        facts.section_choices.keep.insert("isolation".to_owned());
        let kept = build_plan(&facts);
        assert!(
            kept.blockers
                .iter()
                .any(|b| b.kind == CODE_SECTION_CHOICE_INVALID)
        );
        assert_eq!(kept.section_choices_needed, ["isolation"]);
    }

    #[test]
    fn a_new_judged_section_is_wider_than_nothing_only_when_it_grants_something() {
        let grants = only_in_profile(
            "launch_trust",
            launch_trust_body(json!({"tool": ["untrusted_project"]})),
        );
        assert_eq!(grants[0].judgement, Judgement::Wider);
        assert!(!grants[0].unparsed);
        assert!(
            grants[0]
                .verdict_text()
                .contains("WIDER than having no such section")
        );
        assert_eq!(
            build_plan(&with_sections(grants, true)).section_choices_needed,
            ["launch_trust"]
        );

        let nothing = only_in_profile("launch_trust", launch_trust_body(json!({})));
        assert_eq!(nothing[0].judgement, Judgement::NotWider);
        let plan = build_plan(&with_sections(nothing, true));
        assert!(plan.section_choices_needed.is_empty());
        assert!(
            plan.steps[0]
                .notes
                .join("\n")
                .contains("launch_trust (new in this release, taken from the profile; not wider than having no such section")
        );
        assert!(apply_preconditions(&plan, everything_allowed()).is_ok());

        let unparsed = only_in_profile("launch_trust", json!({"schema": 1}));
        assert!(unparsed[0].unparsed);
        assert_eq!(
            build_plan(&with_sections(unparsed, true)).section_choices_needed,
            ["launch_trust"]
        );
    }

    fn command_registration_body(system: serde_json::Value) -> serde_json::Value {
        json!({
            "schema": 2,
            "claim_rules": [],
            "system_source_caps": system
        })
    }

    #[test]
    fn a_retaken_section_gaining_a_system_capability_needs_a_choice() {
        let node = command_registration_body(json!([]));
        let shipped = command_registration_body(json!(["x"]));
        let sections = one_section("command_registration", node, Some(shipped), false);
        assert_eq!(sections[0].judgement, Judgement::Wider);
        let plan = build_plan(&with_sections(sections, true));
        assert_eq!(plan.section_choices_needed, ["command_registration"]);
        assert_eq!(
            apply_preconditions(&plan, everything_allowed())
                .unwrap_err()
                .code,
            CODE_SECTION_CHOICE_REQUIRED
        );
    }

    #[test]
    fn a_new_command_registration_section_with_any_capability_needs_a_reset() {
        let new = only_in_profile(
            "command_registration",
            command_registration_body(json!(["core"])),
        );
        assert_eq!(new[0].judgement, Judgement::Wider);
        let mut facts = with_sections(new, true);
        assert_eq!(
            build_plan(&facts).section_choices_needed,
            ["command_registration"]
        );
        facts
            .section_choices
            .reset
            .insert("command_registration".to_owned());
        assert!(apply_preconditions(&build_plan(&facts), everything_allowed()).is_ok());
    }

    #[test]
    fn a_retaken_section_gaining_an_empty_admit_key_needs_a_choice() {
        let node = launch_trust_body(json!({}));
        let shipped = launch_trust_body(json!({"tool": []}));
        let sections = one_section("launch_trust", node, Some(shipped), false);
        assert_eq!(sections[0].judgement, Judgement::Wider);
        let mut facts = with_sections(sections, true);
        assert_eq!(
            apply_preconditions(&build_plan(&facts), everything_allowed())
                .unwrap_err()
                .code,
            CODE_SECTION_CHOICE_REQUIRED
        );
        facts
            .section_choices
            .reset
            .insert("launch_trust".to_owned());
        assert!(apply_preconditions(&build_plan(&facts), everything_allowed()).is_ok());
    }

    #[test]
    fn a_new_launch_trust_section_with_an_empty_admit_key_needs_a_reset() {
        let new = only_in_profile("launch_trust", launch_trust_body(json!({"tool": []})));
        assert_eq!(new[0].judgement, Judgement::Wider);
        let mut facts = with_sections(new, true);
        assert_eq!(
            apply_preconditions(&build_plan(&facts), everything_allowed())
                .unwrap_err()
                .code,
            CODE_SECTION_CHOICE_REQUIRED
        );
        facts
            .section_choices
            .reset
            .insert("launch_trust".to_owned());
        assert!(apply_preconditions(&build_plan(&facts), everything_allowed()).is_ok());
    }

    #[test]
    fn an_adopted_policy_unfit_for_the_source_kinds_blocks_the_plan() {
        let mut facts = with_sections(Vec::new(), true);
        let fit = build_plan(&facts);
        assert!(
            !fit.blockers
                .iter()
                .any(|blocker| blocker.kind == "upgrade_policy_unfit_for_kinds")
        );
        facts.policy_kind_check = Ok(vec![(
            "launch_trust".to_owned(),
            "names unknown kind `tool`".to_owned(),
        )]);
        let blocked = build_plan(&facts);
        let blocker = blocked
            .blockers
            .iter()
            .find(|blocker| blocker.kind == "upgrade_policy_unfit_for_kinds")
            .expect("an unfit body blocks");
        assert!(blocker.detail.contains("launch_trust"));
        assert!(blocker.detail.contains("unknown kind `tool`"));
    }

    #[test]
    fn unreadable_source_kinds_are_a_failed_check_under_a_replacement() {
        let mut facts = with_sections(Vec::new(), true);
        facts.policy_kind_check = Err("no kind schemas".to_owned());
        let refusal = apply_preconditions(&build_plan(&facts), everything_allowed()).unwrap_err();
        assert_eq!(refusal.code, CODE_CHECK_FAILED);
        let mut settled_facts = settled();
        settled_facts.policy_kind_check = Err("no kind schemas".to_owned());
        assert!(build_plan(&settled_facts).blockers.is_empty());
    }

    #[test]
    fn a_retaken_section_whose_shipped_body_is_another_schema_could_not_be_judged() {
        let node = launch_trust_body(json!({}));
        let shipped = json!({"schema": 2, "admit": {}});
        let sections = one_section("launch_trust", node, Some(shipped), false);
        assert!(sections[0].unparsed);
        assert_eq!(sections[0].judgement, Judgement::Wider);
        assert_eq!(
            build_plan(&with_sections(sections, true)).section_choices_needed,
            ["launch_trust"]
        );
    }

    #[test]
    fn a_launch_trust_body_of_another_schema_could_not_be_judged_and_needs_a_choice() {
        let node = json!({"schema": 2, "admit": {}});
        let shipped = launch_trust_body(json!({}));
        let sections = one_section("launch_trust", node, Some(shipped), true);
        assert!(sections[0].unparsed);
        assert_eq!(sections[0].judgement, Judgement::Wider);
        assert!(
            sections[0]
                .verdict_text()
                .contains("could not be judged: the body does not parse")
        );
        assert_eq!(
            build_plan(&with_sections(sections, true)).section_choices_needed,
            ["launch_trust"]
        );
    }

    #[test]
    fn a_stale_generation_listed_meaning_blind_still_needs_a_choice_for_a_retaken_section() {
        use ryeos_node_runtime::node_policy::generation::InstalledPolicyBodies;
        // What `read_installed_policy_bodies` returns for a generation whose
        // sections no longer load under this release: raw bodies and the
        // operator record, which `policy_sections_of` hands to `own_sections`.
        let installed = InstalledPolicyBodies {
            policies: [("isolation".to_owned(), json!({"schema": 1, "old": true}))]
                .into_iter()
                .collect(),
            operator_sections: Some(BTreeSet::new()),
        };
        let shipped = [("isolation".to_owned(), json!({"schema": 2}))]
            .into_iter()
            .collect();
        let sections = own_sections(
            &installed.policies,
            installed.operator_sections.as_ref(),
            &shipped,
        );
        assert!(sections[0].retaken());
        let mut facts = with_sections(sections, true);
        let plan = build_plan(&facts);
        assert_eq!(plan.section_choices_needed, ["isolation"]);
        assert_eq!(
            apply_preconditions(&plan, everything_allowed())
                .unwrap_err()
                .code,
            CODE_SECTION_CHOICE_REQUIRED
        );
        facts.section_choices.reset.insert("isolation".to_owned());
        assert!(apply_preconditions(&build_plan(&facts), everything_allowed()).is_ok());
    }

    #[test]
    fn the_plan_note_shows_both_values_truncated() {
        let long = json!({"k": "x".repeat(2 * SECTION_VALUE_LIMIT)});
        let text = compact_value(&long);
        assert_eq!(text.chars().count(), SECTION_VALUE_LIMIT + 1);
        assert!(text.ends_with('…'));
        assert_eq!(compact_value(&json!({"b": 1, "a": 2})), "{\"a\":2,\"b\":1}");
    }

    #[test]
    fn the_shipped_profile_digest_moves_the_digest_of_a_substrate_driven_replacement() {
        let mut before = settled();
        before.profile_drift = ProfileDrift::NotChecked {
            reason: "profile digest not recorded".to_owned(),
        };
        before.new_substrate_digest = Ok(NEW_DIGEST.to_owned());
        before.shipped_profile_digest = Ok(Some("sha256:profile-a".to_owned()));
        let mut after = before.clone();
        after.shipped_profile_digest = Ok(Some("sha256:profile-b".to_owned()));
        let plan = build_plan(&before);
        assert!(plan.steps.iter().any(|step| step.kind == "init"));
        assert_eq!(plan.facts["shipped_profile_digest"], "sha256:profile-a");
        assert_ne!(digest_of(&before), digest_of(&after));

        // With no replacement planned the shipped profile is not part of the plan.
        let mut quiet = settled();
        let other = {
            let mut other = settled();
            other.shipped_profile_digest = Ok(Some("sha256:profile-b".to_owned()));
            other
        };
        quiet.shipped_profile_digest = Ok(Some("sha256:profile-a".to_owned()));
        assert_eq!(digest_of(&quiet), digest_of(&other));
    }

    #[test]
    fn an_unreadable_shipped_profile_blocks_a_policy_replacement() {
        let mut facts = settled();
        facts.new_substrate_digest = Ok(NEW_DIGEST.to_owned());
        facts.shipped_profile_digest = Err("signature does not verify".to_owned());
        let plan = build_plan(&facts);
        assert!(
            plan.blockers
                .iter()
                .any(|blocker| blocker.kind == "upgrade_source_unverified")
        );
        assert_eq!(blocked_refusal(&plan).code, CODE_PLAN_BLOCKED);
    }

    #[test]
    fn an_unreadable_recorded_substrate_identity_is_a_failed_check() {
        let mut facts = settled();
        facts.recorded_substrate = Err("cannot be read".to_owned());
        let plan = build_plan(&facts);
        assert_eq!(plan.blockers[0].kind, "substrate_identity_unreadable");
        assert_eq!(blocked_refusal(&plan).code, CODE_CHECK_FAILED);
        let finding = first_upgrade_finding(&plan).unwrap();
        assert!(finding.check_failed);
    }

    #[test]
    fn an_unloadable_trust_registry_for_a_present_profile_record_is_a_failed_check() {
        let mut facts = settled();
        facts.profile_drift = ProfileDrift::Unverifiable {
            reason: "load node signer registry".to_owned(),
        };
        let plan = build_plan(&facts);
        assert_eq!(plan.blockers[0].kind, "profile_identity_unverifiable");
        assert_eq!(blocked_refusal(&plan).code, CODE_CHECK_FAILED);
        assert!(first_upgrade_finding(&plan).unwrap().check_failed);
    }

    #[test]
    fn a_failed_bundle_comparison_is_a_failed_check() {
        let mut facts = settled();
        facts.bundle_drift = Err("list the installed bundles".to_owned());
        let plan = build_plan(&facts);
        assert_eq!(plan.blockers[0].kind, "bundle_check_failed");
        assert_eq!(blocked_refusal(&plan).code, CODE_CHECK_FAILED);
        assert!(first_upgrade_finding(&plan).unwrap().check_failed);
    }

    /// A signed kind schema for `kind` that a launch may admit
    /// `untrusted_project` for, written to `<bundle>/.ryeos/<kind schemas>`.
    fn write_admitting_kind(bundle: &Path, kind: &str, key: &lillux::crypto::Ed25519SigningKey) {
        let dir = bundle
            .join(ryeos_engine::AI_DIR)
            .join(ryeos_engine::KIND_SCHEMAS_DIR)
            .join(kind);
        std::fs::create_dir_all(&dir).unwrap();
        let yaml = format!(
            "location:\n  directory: {kind}s\nresolution: []\ncomposer: handler:ryeos/core/identity\n\
effective_trust:\n  include_references: false\ncomposed_value_contract:\n  root_type: mapping\n  required: {{}}\n\
launch_trust:\n  allowed_spaces: [bundle, project]\n  allowed_trust: [trusted_bundle, trusted_project]\n  operator_may_admit: [untrusted_project]\n\
execution:\n  thread_profile:\n    name: {kind}_run\n    root_executable: true\n    supports_interrupt: false\n    supports_continuation: false\n  delegate:\n    via: runtime_registry\n\
formats:\n  - extensions: [\".md\"]\n    parser: parser:ryeos/core/markdown/directive\n    signature:\n      prefix: \"<!--\"\n      suffix: \"-->\"\n"
        );
        std::fs::write(
            dir.join(format!("{kind}.kind-schema.yaml")),
            lillux::signature::sign_content(&yaml, key, "#", None),
        )
        .unwrap();
    }

    /// Mark `bundle` as a published bundle tree, so tree discovery lists it.
    fn publish_bundle(bundle: &Path) {
        let ai = bundle.join(ryeos_engine::AI_DIR);
        std::fs::create_dir_all(&ai).unwrap();
        std::fs::write(ai.join("manifest.yaml"), "").unwrap();
    }

    fn trust_of(key: &lillux::crypto::Ed25519SigningKey) -> ryeos_engine::trust::TrustStore {
        let vk = key.public_key();
        ryeos_engine::trust::TrustStore::from_signers(vec![ryeos_engine::trust::TrustedSigner {
            fingerprint: ryeos_engine::trust::compute_fingerprint(&vk),
            verifying_key: vk,
            label: None,
        }])
    }

    /// The tree carries `core` (kind `directive`) and `extra` (kind `gadget`);
    /// the node has `kept` (kind `widget`) installed and no policy generation.
    struct KindTree {
        _dir: tempfile::TempDir,
        app: PathBuf,
        source: PathBuf,
        trust: ryeos_engine::trust::TrustStore,
    }

    fn kind_tree() -> KindTree {
        let dir = tempfile::tempdir().unwrap();
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[7u8; 32]);
        let app = dir.path().join("app");
        let source = dir.path().join("source");
        for (name, kind) in [("core", "directive"), ("extra", "gadget")] {
            let bundle = source.join(name);
            publish_bundle(&bundle);
            write_admitting_kind(&bundle, kind, &key);
        }
        let kept = app.join(ryeos_engine::AI_DIR).join("bundles").join("kept");
        write_admitting_kind(&kept, "widget", &key);
        KindTree {
            trust: trust_of(&key),
            app,
            source,
            _dir: dir,
        }
    }

    fn launch_trust_admitting(kind: &str) -> serde_json::Value {
        launch_trust_body(json!({ kind: ["untrusted_project"] }))
    }

    #[test]
    fn a_real_tree_kind_check_names_the_unfit_body_and_passes_the_fit_one() {
        let tree = kind_tree();
        let roots = vec![tree.source.join("core")];
        let fit = launch_trust_admitting("directive");
        let unknown = launch_trust_admitting("gadget");
        let too_wide = launch_trust_body(json!({"directive": ["trusted_node"]}));
        // One fit body checks clean.
        assert_eq!(
            kind_check_of(&roots, &tree.trust, &[("launch_trust", &fit)]).unwrap(),
            Vec::new()
        );
        // A kind the roots do not provide, and a class the kind does not let
        // an operator admit, are each reported against the section.
        for body in [&unknown, &too_wide] {
            let unfit = kind_check_of(&roots, &tree.trust, &[("launch_trust", body)]).unwrap();
            assert_eq!(unfit.len(), 1);
            assert_eq!(unfit[0].0, "launch_trust");
        }
        assert!(
            kind_check_of(&roots, &tree.trust, &[("launch_trust", &unknown)]).unwrap()[0]
                .1
                .contains("unknown kind `gadget`")
        );
        // A signature that does not verify makes the kinds unreadable.
        let stranger = trust_of(&lillux::crypto::Ed25519SigningKey::from_seed(&[9u8; 32]));
        assert!(kind_check_of(&roots, &stranger, &[("launch_trust", &fit)]).is_err());
    }

    #[test]
    fn a_replacement_judges_a_body_against_the_profile_bundles_alone() {
        let tree = kind_tree();
        let profile = |bundles: &[&str], body: serde_json::Value| -> NamedShippedProfile {
            Ok(Some((
                ryeos_node::ShippedNodeProfile {
                    digest: "sha256:p".to_owned(),
                    policies: [("launch_trust".to_owned(), body)].into(),
                    bundles: bundles.iter().map(|name| (*name).to_owned()).collect(),
                },
                tree.trust.clone(),
            )))
        };
        let check = |bundles: &[&str], body: serde_json::Value| {
            policy_kind_check_of(
                &tree.app,
                &tree.source,
                &profile(bundles, body),
                &SectionChoices::default(),
            )
            .unwrap()
        };
        // `gadget` comes from `extra`, which the profile selects or not.
        assert!(check(&["core", "extra"], launch_trust_admitting("gadget")).is_empty());
        let outside = check(&["core"], launch_trust_admitting("gadget"));
        assert_eq!(outside.len(), 1);
        assert!(outside[0].1.contains("unknown kind `gadget`"));
        // An installed bundle the profile does not select is removed by the
        // init, so its kinds are not roots.
        assert_eq!(check(&["core"], launch_trust_admitting("widget")).len(), 1);
        assert!(check(&["core"], launch_trust_admitting("directive")).is_empty());
    }

    #[test]
    fn an_init_without_a_profile_keeps_installed_bundles_and_takes_every_tree_bundle() {
        let tree = kind_tree();
        let roots = bundles_only_roots(&tree.app, &tree.source).unwrap();
        // The tree's bundles come from the tree, the installed bundle the
        // tree lacks from the node.
        assert_eq!(
            roots,
            vec![
                tree.source.join("core"),
                tree.source.join("extra"),
                tree.app
                    .join(ryeos_engine::AI_DIR)
                    .join("bundles")
                    .join("kept"),
            ]
        );
        // A body naming the kind only the kept bundle provides is fit; one
        // naming a kind no bundle provides is not.
        let kept = launch_trust_admitting("widget");
        let none = launch_trust_admitting("nothing");
        assert!(
            kind_check_of(&roots, &tree.trust, &[("launch_trust", &kept)])
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            kind_check_of(&roots, &tree.trust, &[("launch_trust", &none)])
                .unwrap()
                .len(),
            1
        );
        // A tree copy replaces the installed one of the same name.
        let replaced = tree
            .app
            .join(ryeos_engine::AI_DIR)
            .join("bundles")
            .join("core");
        std::fs::create_dir_all(&replaced).unwrap();
        let roots = bundles_only_roots(&tree.app, &tree.source).unwrap();
        assert!(roots.contains(&tree.source.join("core")));
        assert!(!roots.contains(&replaced));
    }

    /// A node whose policy generation is signed by its own key on disk, a
    /// trust registry that verifies it and the bundle signer, a source tree
    /// with `core` (kind `tool`), and an installed bundle `kept` (kind
    /// `widget`).
    struct SignedNode {
        _dir: tempfile::TempDir,
        app: PathBuf,
        source: PathBuf,
        identity: ryeos_node_runtime::identity::NodeIdentity,
        trust: ryeos_engine::trust::TrustStore,
    }

    impl SignedNode {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let key = lillux::crypto::Ed25519SigningKey::from_seed(&[7u8; 32]);
            let app = dir.path().join("app");
            let source = dir.path().join("source");
            let core = source.join("core");
            publish_bundle(&core);
            write_admitting_kind(&core, "tool", &key);
            write_admitting_kind(
                &app.join(ryeos_engine::AI_DIR).join("bundles").join("kept"),
                "widget",
                &key,
            );
            // Pinning creates the node key and its public identity.
            ryeos_engine::test_support::pin_signer(
                &app,
                &key.public_key(),
                "publisher",
                ryeos_engine::trust::SignerRole::Publisher,
                ryeos_engine::trust::SignerScope::publisher_default(),
            );
            let identity = ryeos_node_runtime::identity::NodeIdentity::load(
                &app.join(ryeos_engine::AI_DIR)
                    .join("node/identity/private_key.pem"),
            )
            .unwrap();
            let trust = ryeos_engine::trust::TrustStore::load_node_registry(&app).unwrap();
            Self {
                _dir: dir,
                app,
                source,
                identity,
                trust,
            }
        }

        /// Replace the node's generation with a `launch_trust` section
        /// naming `kind`, signed by the node key, and the operator record
        /// listing `recorded` sections (`None` leaves the record absent).
        fn install_launch_trust(&self, kind: &str, recorded: Option<&[&str]>) {
            let policies: std::collections::BTreeMap<String, serde_json::Value> =
                [("launch_trust".to_owned(), launch_trust_admitting(kind))].into();
            ryeos_node_runtime::node_policy::generation::test_support::install_signed_generation(
                &self.app,
                &self.identity,
                &policies,
                recorded,
            );
        }

        /// The profile the tree ships: `core` and a `launch_trust` naming
        /// the unknown kind `gadget`.
        fn profile(&self) -> NamedShippedProfile {
            Ok(Some((
                ryeos_node::ShippedNodeProfile {
                    digest: "sha256:p".to_owned(),
                    policies: [("launch_trust".to_owned(), launch_trust_admitting("gadget"))]
                        .into(),
                    bundles: ["core".to_owned()].into_iter().collect(),
                },
                self.trust.clone(),
            )))
        }

        fn policy_check(&self, choices: &SectionChoices) -> Vec<(String, String)> {
            policy_kind_check_of(&self.app, &self.source, &self.profile(), choices).unwrap()
        }
    }

    fn choose(keep: &[&str], reset: &[&str]) -> SectionChoices {
        let names = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        SectionChoices {
            keep: names(keep),
            reset: names(reset),
        }
    }

    #[test]
    fn a_node_signed_generation_decides_which_body_a_replacement_checks() {
        let node = SignedNode::new();
        // The node's own body is fit; the shipped one names an unknown kind.
        node.install_launch_trust("tool", Some(&["launch_trust"]));

        // An operator-recorded section is carried, so the node's body is
        // the one checked.
        assert!(node.policy_check(&SectionChoices::default()).is_empty());

        // Resetting it takes the shipped body, which is unfit.
        let reset = node.policy_check(&choose(&[], &["launch_trust"]));
        assert_eq!(reset.len(), 1);
        assert_eq!(reset[0].0, "launch_trust");
        assert!(reset[0].1.contains("unknown kind `gadget`"), "{reset:?}");

        // A section the record does not list is retaken from the profile.
        node.install_launch_trust("tool", Some(&[]));
        let retaken = node.policy_check(&SectionChoices::default());
        assert_eq!(retaken.len(), 1);
        assert!(retaken[0].1.contains("unknown kind `gadget`"));

        // Keeping it switches back to the node's body.
        assert!(
            node.policy_check(&choose(&["launch_trust"], &[]))
                .is_empty()
        );

        // A generation with no record has no retaken section, so the node's
        // body is the one checked.
        node.install_launch_trust("tool", None);
        assert!(node.policy_check(&SectionChoices::default()).is_empty());
    }

    #[test]
    fn a_node_signed_generation_is_checked_against_the_kept_and_tree_bundles() {
        let node = SignedNode::new();
        node.install_launch_trust("tool", Some(&["launch_trust"]));
        // `tool` comes from the tree's `core`.
        assert_eq!(
            bundles_kind_check_of(&node.app, &node.source).unwrap(),
            Vec::new()
        );
        // `widget` comes from the installed bundle the tree lacks.
        node.install_launch_trust("widget", Some(&["launch_trust"]));
        assert!(
            bundles_kind_check_of(&node.app, &node.source)
                .unwrap()
                .is_empty()
        );
        // `gadget` is provided by no bundle of the set.
        node.install_launch_trust("gadget", Some(&["launch_trust"]));
        let unfit = bundles_kind_check_of(&node.app, &node.source).unwrap();
        assert_eq!(unfit.len(), 1);
        assert_eq!(unfit[0].0, "launch_trust");
        assert!(unfit[0].1.contains("unknown kind `gadget`"), "{unfit:?}");
        // A member changed after signing leaves nothing to check here.
        let member = ryeos_node_runtime::node_policy::generation::policy_directory(&node.app)
            .join("launch_trust.yaml");
        let mut text = std::fs::read_to_string(&member).unwrap();
        text.push_str("tampered: true\n");
        std::fs::write(&member, text).unwrap();
        assert!(
            bundles_kind_check_of(&node.app, &node.source)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_bundles_only_plan_blocks_on_a_body_unfit_for_the_kept_kinds() {
        let mut facts = settled();
        facts.bundle_drift = Ok(BundleDrift {
            differing: vec![BundleVersions {
                name: "core".to_owned(),
                installed: "1".to_owned(),
                source: "2".to_owned(),
            }],
            ..BundleDrift::default()
        });
        facts.bundles_kind_check = Ok(vec![(
            "host_access".to_owned(),
            "names unknown kind `tool`".to_owned(),
        )]);
        let plan = build_plan(&facts);
        let blocker = plan
            .blockers
            .iter()
            .find(|blocker| blocker.kind == "upgrade_policy_unfit_for_kinds")
            .expect("a bundle change that strands the policy blocks");
        assert!(blocker.detail.contains("host_access"));
        facts.bundles_kind_check = Err("no kind schemas".to_owned());
        assert!(
            build_plan(&facts)
                .blockers
                .iter()
                .any(|blocker| blocker.kind == "source_kinds_unreadable")
        );
        // Nothing changes, so nothing is checked.
        let mut idle = settled();
        idle.bundles_kind_check = Err("no kind schemas".to_owned());
        assert!(build_plan(&idle).blockers.is_empty());
    }

    // ── D8: stored record schemas ───────────────────────────────────────

    const HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn plant(app: &Path, relative: &str, text: &str) {
        let path = ryeos_engine::trust::principal_pins_dir(app).join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn pin_name() -> String {
        format!("{HEX}.pin.json")
    }

    fn record_name() -> String {
        format!("{HEX}.{HEX}.record.json")
    }

    fn tombstone_name() -> String {
        format!("revoked/{HEX}.json")
    }

    fn record_text(schema: &str) -> String {
        record_text_with(
            ryeos_engine::trust::PRINCIPAL_RECORD_INCEPTION_SCHEMA,
            schema,
        )
    }

    fn record_text_with(inception: &str, schema: &str) -> String {
        format!(
            r#"{{"principal":"p","root_public":"k","inception":{{"body":{{"schema":"{inception}"}}}},"events":[{{"body":{{"schema":"{schema}"}}}}]}}"#
        )
    }

    fn kinds_found(found: &[StoredRecordFinding]) -> Vec<&'static str> {
        found.iter().map(|record| record.record_kind).collect()
    }

    fn plant_registry_pin(app: &Path, name: &str, fingerprint: &str) {
        let dir = ryeos_api::registry_pin::registry_pins_dir(app);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(format!("{name}.yaml")),
            format!(
                "# ryeos:signed:x\nschema: ryeos/registry-pin/v1\nname: {name}\nurl: https://example.invalid\nnode_fingerprint: {fingerprint}\n"
            ),
        )
        .unwrap();
    }

    #[test]
    fn a_lowercase_registry_pin_gives_no_finding() {
        let app = tempfile::tempdir().unwrap();
        plant_registry_pin(app.path(), "main", &"ab".repeat(32));
        assert_eq!(detect_stored_records(app.path()), Ok(Vec::new()));
    }

    #[test]
    fn an_uppercase_registry_pin_fingerprint_is_a_finding() {
        let app = tempfile::tempdir().unwrap();
        let upper = "AB".repeat(32);
        plant_registry_pin(app.path(), "main", &upper);
        let found = detect_stored_records(app.path()).unwrap();
        assert_eq!(kinds_found(&found), ["registry pin"]);
        assert!(found[0].found.contains(&upper), "{:?}", found[0]);
        assert!(found[0].expected.contains("64 lowercase hex"));
        assert!(found[0].file.ends_with("main.yaml"));
        assert!(found[0].cure.contains("ryeos registry add"));
    }

    #[test]
    fn a_registry_pin_without_a_fingerprint_is_damaged() {
        let app = tempfile::tempdir().unwrap();
        let dir = ryeos_api::registry_pin::registry_pins_dir(app.path());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("main.yaml"), "schema: ryeos/registry-pin/v1\n").unwrap();
        assert!(detect_stored_records(app.path()).is_err());
    }

    #[test]
    fn a_node_hook_source_at_the_earlier_path_is_a_finding_naming_the_rename() {
        let app = tempfile::tempdir().unwrap();
        assert_eq!(detect_stored_records(app.path()), Ok(Vec::new()));
        let file = ryeos_engine::hooks::renamed_node_hooks_file(app.path());
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "category: ryeos-runtime/hooks\n").unwrap();
        let found = detect_stored_records(app.path()).unwrap();
        assert_eq!(kinds_found(&found), ["node hook source"]);
        assert!(
            found[0].file.ends_with("hooks/operator.yaml"),
            "{:?}",
            found[0]
        );
        assert!(found[0].cure.contains("hooks/node.yaml"), "{:?}", found[0]);
    }

    #[test]
    fn each_file_left_in_the_retired_key_links_directory_is_a_finding() {
        let app = tempfile::tempdir().unwrap();
        let links = ryeos_engine::trust::retired_key_links_dir(app.path());
        std::fs::create_dir_all(links.join("revoked")).unwrap();
        assert_eq!(detect_stored_records(app.path()), Ok(Vec::new()));
        std::fs::write(
            links.join("aa.json"),
            "{\"link\":{\"body\":{\"key\":\"fp:11\",\"principal\":\"pid:v1:22\",\"not_after\":\"t\"}}}",
        )
        .unwrap();
        std::fs::write(
            links.join("revoked/bb.json"),
            "{\"link_id\":\"bb\",\"revoked_at\":\"t\"}",
        )
        .unwrap();
        let found = detect_stored_records(app.path()).unwrap();
        assert_eq!(kinds_found(&found), ["key link", "key link"]);
        assert!(found[0].file.ends_with("aa.json"), "{:?}", found[0]);
        assert!(
            found[0].found.contains("key fp:11 joined to pid:v1:22"),
            "{:?}",
            found[0]
        );
        assert!(
            found[1].found.contains("withdrawal (link bb)"),
            "{:?}",
            found[1]
        );
        assert!(
            found[0].describe().starts_with("key link "),
            "{}",
            found[0].describe()
        );
        assert!(found[0].cure.contains("key_links_retired"));
        assert!(found[0].cure.contains("ryeos trust principal pin"));
        // The caveats the daemon's refusal gives come with this finding too:
        // no command in this release writes the record event, and a grant
        // gives scopes but not ownership.
        assert_eq!(
            found[0].cure,
            format!(
                "{} (key_links_retired in `ryeos node doctor` lists every file)",
                ryeos_engine::trust::key_links_retired_cure(app.path())
            )
        );
        assert!(
            found[0]
                .cure
                .contains("This release has no command that writes that event"),
            "{}",
            found[0].cure
        );
        assert!(
            found[0]
                .cure
                .contains("a grant gives the key scopes but not its owner"),
            "{}",
            found[0].cure
        );
    }

    #[test]
    fn an_absent_principal_store_and_policy_give_no_finding() {
        let app = tempfile::tempdir().unwrap();
        assert_eq!(detect_stored_records(app.path()), Ok(Vec::new()));
    }

    #[test]
    fn current_principal_records_give_no_finding() {
        let app = tempfile::tempdir().unwrap();
        plant(
            app.path(),
            &pin_name(),
            &format!(
                "# ryeos:signed:x\n{{\"schema\":\"{}\"}}",
                ryeos_engine::trust::PRINCIPAL_PIN_SCHEMA
            ),
        );
        plant(
            app.path(),
            &tombstone_name(),
            &format!(
                "{{\"schema_version\":{}}}",
                ryeos_engine::trust::PRINCIPAL_PIN_STORE_SCHEMA_VERSION
            ),
        );
        plant(
            app.path(),
            &record_name(),
            &record_text(ryeos_engine::trust::PRINCIPAL_EVENT_SCHEMA),
        );
        assert_eq!(detect_stored_records(app.path()), Ok(Vec::new()));
    }

    #[test]
    fn an_older_pin_is_a_finding() {
        let app = tempfile::tempdir().unwrap();
        plant(
            app.path(),
            &pin_name(),
            r#"{"schema":"ryeos/principal-pin/v1"}"#,
        );
        let found = detect_stored_records(app.path()).unwrap();
        assert_eq!(kinds_found(&found), ["principal pin"]);
        assert_eq!(found[0].found, "ryeos/principal-pin/v1");
        assert_eq!(found[0].expected, ryeos_engine::trust::PRINCIPAL_PIN_SCHEMA);
        assert!(found[0].file.ends_with(&pin_name()));
        assert!(found[0].cure.contains("ryeos trust principal pin"));
    }

    #[test]
    fn an_older_store_version_tombstone_is_a_finding() {
        let app = tempfile::tempdir().unwrap();
        plant(app.path(), &tombstone_name(), r#"{"schema_version":1}"#);
        let found = detect_stored_records(app.path()).unwrap();
        assert_eq!(kinds_found(&found), ["principal-pin store"]);
        assert_eq!(found[0].found, "1");
        assert_eq!(found[0].expected, "2");
    }

    #[test]
    fn an_older_principal_record_is_a_finding() {
        let app = tempfile::tempdir().unwrap();
        plant(
            app.path(),
            &record_name(),
            &record_text("ryeos/principal-event/v1"),
        );
        let found = detect_stored_records(app.path()).unwrap();
        assert_eq!(kinds_found(&found), ["principal record"]);
        assert_eq!(found[0].found, "ryeos/principal-event/v1");
        assert_eq!(found[0].expected, principal_record_expected());
    }

    #[test]
    fn a_principal_record_without_its_signed_inception_is_a_finding() {
        let app = tempfile::tempdir().unwrap();
        plant(
            app.path(),
            &record_name(),
            &format!(
                r#"{{"principal":"p","root_public":"k","events":[{{"body":{{"schema":"{}"}}}}]}}"#,
                ryeos_engine::trust::PRINCIPAL_EVENT_SCHEMA
            ),
        );
        let found = detect_stored_records(app.path()).unwrap();
        assert_eq!(kinds_found(&found), ["principal record"]);
        assert_eq!(found[0].found, "no signed inception");
        assert!(
            found[0]
                .expected
                .contains("ryeos/principal-record-inception/v1")
        );
    }

    #[test]
    fn a_principal_record_with_another_inception_schema_is_a_finding() {
        let app = tempfile::tempdir().unwrap();
        plant(
            app.path(),
            &record_name(),
            &record_text_with(
                "ryeos/principal-record-inception/v0",
                ryeos_engine::trust::PRINCIPAL_EVENT_SCHEMA,
            ),
        );
        let found = detect_stored_records(app.path()).unwrap();
        assert_eq!(kinds_found(&found), ["principal record"]);
        assert_eq!(
            found[0].found,
            "inception ryeos/principal-record-inception/v0"
        );
    }

    #[test]
    fn a_damaged_principal_document_is_an_unobserved_check() {
        for (name, text) in [
            (pin_name(), "{not json"),
            (pin_name(), r#"{"head_seq":1}"#),
            (tombstone_name(), r#"{"pin_id":"x"}"#),
            (tombstone_name(), "{"),
            (record_name(), r#"{"events":[{"body":{}}]}"#),
            (record_name(), r#"{"principal":"p"}"#),
        ] {
            let app = tempfile::tempdir().unwrap();
            plant(app.path(), &name, text);
            let observed = detect_stored_records(app.path());
            assert!(observed.is_err(), "{name}: {text}");
        }
    }

    #[test]
    fn an_oversized_principal_document_is_an_unobserved_check() {
        let app = tempfile::tempdir().unwrap();
        let big = " ".repeat(ryeos_engine::trust::MAX_TRUST_DOCUMENT_BYTES as usize + 1);
        plant(app.path(), &pin_name(), &big);
        assert!(detect_stored_records(app.path()).is_err());
    }

    #[test]
    fn a_symlinked_principal_document_is_not_followed() {
        let app = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(
            outside.path().join("pin.json"),
            r#"{"schema":"ryeos/principal-pin/v1"}"#,
        )
        .unwrap();
        let dir = ryeos_engine::trust::principal_pins_dir(app.path());
        std::fs::create_dir_all(&dir).unwrap();
        lillux::create_tree_symlink(&outside.path().join("pin.json"), &dir.join(pin_name()))
            .unwrap();
        let observed = detect_stored_records(app.path());
        assert!(
            !matches!(&observed, Ok(found) if !found.is_empty()),
            "the link target was read"
        );
    }

    fn evidence_section(evidence: serde_json::Value) -> serde_json::Value {
        json!({"catalogs": [{"calibration_execution_environment": {
            "platform": {"qualification_probe_evidence": evidence}
        }}]})
    }

    #[test]
    fn current_platform_evidence_gives_no_finding() {
        let section = evidence_section(json!({
            "schema": ryeos_api::handlers::bundle_release::PLATFORM_EVIDENCE_SCHEMA,
            "schema_version": ryeos_api::handlers::bundle_release::PLATFORM_EVIDENCE_SCHEMA_VERSION,
        }));
        assert_eq!(
            platform_evidence_findings(Path::new("p/bundle_publication.yaml"), &section),
            Ok(Vec::new())
        );
        assert_eq!(
            platform_evidence_findings(Path::new("p"), &json!({"catalogs": []})),
            Ok(Vec::new())
        );
    }

    #[test]
    fn older_platform_evidence_is_a_finding() {
        let section = evidence_section(json!({
            "schema": "ryeos.development_platform_evidence.v1",
            "schema_version": 1,
        }));
        let found =
            platform_evidence_findings(Path::new("p/bundle_publication.yaml"), &section).unwrap();
        assert_eq!(kinds_found(&found), ["calibration platform evidence"]);
        assert_eq!(
            found[0].found,
            "ryeos.development_platform_evidence.v1 version 1"
        );
        assert!(found[0].cure.contains("release calibration again"));
    }

    #[test]
    fn damaged_platform_evidence_is_an_unobserved_check() {
        for section in [
            evidence_section(json!("not an object")),
            json!({"catalogs": [{}]}),
            json!({}),
        ] {
            assert!(
                platform_evidence_findings(Path::new("p"), &section).is_err(),
                "{section}"
            );
        }
    }

    #[test]
    fn platform_evidence_with_an_absent_schema_field_is_a_finding() {
        for (evidence, found) in [
            (json!({"schema_version": 2}), "absent version 2"),
            (
                json!({"schema": ryeos_api::handlers::bundle_release::PLATFORM_EVIDENCE_SCHEMA}),
                "ryeos.development_platform_evidence.v2 version absent",
            ),
            (
                json!({"schema": 2, "schema_version": "2"}),
                "absent version absent",
            ),
            (json!({}), "absent version absent"),
        ] {
            let found_list =
                platform_evidence_findings(Path::new("p"), &evidence_section(evidence)).unwrap();
            assert_eq!(found_list.len(), 1);
            assert_eq!(found_list[0].found, found);
        }
    }

    // The pin, tombstone and record loaders parse each document into a struct
    // that requires its schema field, so a missing one is a malformed
    // document there and a damaged one here.
    #[test]
    fn a_principal_document_with_its_schema_field_absent_is_damaged_as_the_loader_refuses_it() {
        for (name, text) in [
            (pin_name(), r#"{"principal":"p"}"#),
            (tombstone_name(), r#"{"pin_id":"x"}"#),
            (record_name(), r#"{"events":[{"body":{"seq":1}}]}"#),
            (record_name(), r#"{"inception":{"body":{}},"events":[]}"#),
        ] {
            let app = tempfile::tempdir().unwrap();
            plant(app.path(), &name, text);
            assert!(detect_stored_records(app.path()).is_err(), "{name}");
        }
    }

    #[test]
    fn an_unreadable_policy_generation_is_an_unobserved_calibration_check() {
        let app = tempfile::tempdir().unwrap();
        let directory = ryeos_node_runtime::node_policy::generation::policy_directory(app.path());
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("bundle_publication.yaml"), "not signed").unwrap();
        assert!(detect_calibration_evidence(app.path()).is_err());
    }

    // ── D8 readers 5 and 6: accounting ledger, provider spend documents ──

    fn ledger_header(application_id: i32, user_version: i32) -> Vec<u8> {
        let mut bytes = vec![0_u8; 4096];
        bytes[..16].copy_from_slice(b"SQLite format 3\0");
        bytes[60..64].copy_from_slice(&user_version.to_be_bytes());
        bytes[68..72].copy_from_slice(&application_id.to_be_bytes());
        bytes
    }

    fn runtime_state(app: &Path) -> PathBuf {
        let state = ryeos_engine::roots::RuntimeRoot::new(app.to_path_buf()).state();
        std::fs::create_dir_all(&state).unwrap();
        state
    }

    fn plant_ledger(app: &Path, application_id: i32, user_version: i32) -> PathBuf {
        let path = runtime_state(app).join(ryeos_app::accounting_db::ACCOUNTING_DB_FILENAME);
        std::fs::write(&path, ledger_header(application_id, user_version)).unwrap();
        path
    }

    #[test]
    fn an_absent_accounting_ledger_gives_no_finding() {
        let app = tempfile::tempdir().unwrap();
        assert_eq!(detect_accounting_ledger(app.path()), Ok(Vec::new()));
        runtime_state(app.path());
        assert_eq!(detect_accounting_ledger(app.path()), Ok(Vec::new()));
    }

    #[test]
    fn a_current_accounting_ledger_gives_no_finding() {
        let app = tempfile::tempdir().unwrap();
        plant_ledger(
            app.path(),
            ryeos_app::accounting_db::ACCOUNTING_APP_ID,
            ryeos_app::accounting_db::ACCOUNTING_SCHEMA_VERSION,
        );
        assert_eq!(detect_stored_records(app.path()), Ok(Vec::new()));
    }

    #[test]
    fn an_older_accounting_ledger_is_a_finding_with_the_reset_cure() {
        let app = tempfile::tempdir().unwrap();
        let older = ryeos_app::accounting_db::ACCOUNTING_SCHEMA_VERSION - 1;
        let path = plant_ledger(
            app.path(),
            ryeos_app::accounting_db::ACCOUNTING_APP_ID,
            older,
        );
        let found = detect_stored_records(app.path()).unwrap();
        assert_eq!(kinds_found(&found), ["accounting ledger"]);
        assert_eq!(found[0].found, older.to_string());
        assert_eq!(
            found[0].expected,
            ryeos_app::accounting_db::ACCOUNTING_SCHEMA_VERSION.to_string()
        );
        assert_eq!(found[0].file, path.display().to_string());
        assert!(
            found[0]
                .cure
                .contains("ryeos node reset accounting-ledger --confirm")
        );
        assert!(found[0].cure.contains("unsettled reservations"));
    }

    #[test]
    fn a_newer_accounting_ledger_is_a_finding_with_no_reset_cure() {
        let app = tempfile::tempdir().unwrap();
        let newer = ryeos_app::accounting_db::ACCOUNTING_SCHEMA_VERSION + 1;
        plant_ledger(
            app.path(),
            ryeos_app::accounting_db::ACCOUNTING_APP_ID,
            newer,
        );
        let found = detect_stored_records(app.path()).unwrap();
        assert_eq!(kinds_found(&found), ["accounting ledger"]);
        assert_eq!(found[0].found, newer.to_string());
        assert!(!found[0].cure.contains("reset accounting-ledger"));
        assert!(found[0].cure.contains("newer ledger"));
    }

    #[test]
    fn a_damaged_accounting_ledger_is_an_unobserved_check() {
        let app = tempfile::tempdir().unwrap();
        let path = runtime_state(app.path()).join(ryeos_app::accounting_db::ACCOUNTING_DB_FILENAME);
        for bytes in [
            b"not a database".to_vec(),
            ledger_header(1234, 3),
            ledger_header(ryeos_app::accounting_db::ACCOUNTING_APP_ID, 0),
        ] {
            std::fs::write(&path, bytes).unwrap();
            assert!(detect_stored_records(app.path()).is_err());
        }
    }

    #[test]
    fn an_accounting_ledger_with_a_pending_wal_gives_no_finding_and_never_blocks_a_start() {
        let app = tempfile::tempdir().unwrap();
        let path = plant_ledger(
            app.path(),
            ryeos_app::accounting_db::ACCOUNTING_APP_ID,
            ryeos_app::accounting_db::ACCOUNTING_SCHEMA_VERSION - 1,
        );
        let wal = path.with_file_name("accounting.sqlite3-wal");
        std::fs::write(&wal, b"").unwrap();
        assert!(detect_stored_records(app.path()).unwrap().len() == 1);
        // A running or uncleanly stopped node has a pending log: its header
        // may be stale, so it is neither read nor a blocker (the daemon's open
        // gate decides).
        std::fs::write(&wal, b"x").unwrap();
        assert_eq!(detect_stored_records(app.path()), Ok(Vec::new()));
    }

    #[test]
    fn a_symlinked_accounting_ledger_is_not_followed() {
        let app = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("ledger");
        std::fs::write(
            &target,
            ledger_header(
                ryeos_app::accounting_db::ACCOUNTING_APP_ID,
                ryeos_app::accounting_db::ACCOUNTING_SCHEMA_VERSION - 1,
            ),
        )
        .unwrap();
        let link = runtime_state(app.path()).join(ryeos_app::accounting_db::ACCOUNTING_DB_FILENAME);
        lillux::create_tree_symlink(&target, &link).unwrap();
        let observed = detect_accounting_ledger(app.path());
        assert!(
            !matches!(&observed, Ok(found) if !found.is_empty()),
            "the link target was read"
        );
    }

    #[test]
    fn an_older_accounting_ledger_blocks_the_plan_and_is_reported() {
        let app = tempfile::tempdir().unwrap();
        plant_ledger(
            app.path(),
            ryeos_app::accounting_db::ACCOUNTING_APP_ID,
            ryeos_app::accounting_db::ACCOUNTING_SCHEMA_VERSION - 1,
        );
        let mut facts = settled();
        facts.stored_records = detect_stored_records(app.path());
        let plan = build_plan(&facts);
        assert!(plan.steps.is_empty());
        assert_eq!(plan.blockers.len(), 1);
        assert_eq!(plan.blockers[0].kind, "stored_record_schema_refused");
        assert!(plan.blockers[0].detail.contains("accounting ledger"));
        assert!(
            plan.blockers[0]
                .detail
                .contains("ryeos node reset accounting-ledger --confirm")
        );
        let finding = first_upgrade_finding(&plan).expect("a refused ledger is reported");
        assert!(!finding.check_failed);
        assert_eq!(blocked_refusal(&plan).code, CODE_PLAN_BLOCKED);
    }

    fn plant_provider(app: &Path, name: &str, text: &str) -> PathBuf {
        let dir = app
            .join(ryeos_engine::AI_DIR)
            .join(NODE_PROVIDER_CONFIG_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    fn provider_text(tariff: u32, cap: u32) -> String {
        format!(
            "# ryeos:signed:x\nfamily: chat_completions\nspend_authority:\n  billing_principal: p\n  tariff:\n    schema_version: {tariff}\n    unit: usd\nprofiles:\n  - name: capped\n    match: [\"c-*\"]\n    spend_authority:\n      billing_principal: p\n      request_charge_cap:\n        schema_version: {cap}\n        unit: usd\n"
        )
    }

    #[test]
    fn an_absent_provider_config_directory_gives_no_finding() {
        let app = tempfile::tempdir().unwrap();
        assert_eq!(
            detect_provider_config_spend_schemas(app.path()),
            Ok(Vec::new())
        );
    }

    #[test]
    fn current_provider_spend_documents_and_configs_without_any_give_no_finding() {
        use ryeos_app::accounting_version::{
            PROVIDER_CHARGE_CAP_SCHEMA_VERSION, SPEND_TARIFF_SCHEMA_VERSION,
        };
        let app = tempfile::tempdir().unwrap();
        plant_provider(
            app.path(),
            "current.yaml",
            &provider_text(
                SPEND_TARIFF_SCHEMA_VERSION,
                PROVIDER_CHARGE_CAP_SCHEMA_VERSION,
            ),
        );
        plant_provider(app.path(), "plain.yaml", "family: chat_completions\n");
        plant_provider(
            app.path(),
            "no-contract.yml",
            "family: x\nspend_authority:\n  billing_principal: p\nprofiles:\n  - name: a\n    match: [a]\n",
        );
        plant_provider(app.path(), "notes.txt", "{not read");
        assert_eq!(detect_stored_records(app.path()), Ok(Vec::new()));
    }

    #[test]
    fn older_provider_tariff_and_cap_documents_are_findings() {
        let app = tempfile::tempdir().unwrap();
        let path = plant_provider(app.path(), "old.yaml", &provider_text(1, 1));
        let found = detect_stored_records(app.path()).unwrap();
        let mut kinds = kinds_found(&found);
        kinds.sort_unstable();
        assert_eq!(
            kinds,
            ["provider config charge cap", "provider config tariff"]
        );
        for finding in &found {
            assert_eq!(finding.found, "1");
            assert_eq!(
                finding.expected,
                ryeos_app::accounting_version::SPEND_TARIFF_SCHEMA_VERSION.to_string()
            );
            assert_eq!(finding.file, path.display().to_string());
            assert!(finding.cure.contains("re-sign the config"));
            assert!(finding.cure.contains("`currency` to `unit`"));
        }
    }

    #[test]
    fn a_damaged_provider_config_is_an_unobserved_check() {
        for text in [
            "family: [unclosed",
            "- just\n- a list\n",
            "spend_authority:\n  tariff:\n    unit: usd\n",
            "spend_authority:\n  tariff:\n    schema_version: two\n",
            "spend_authority: text\n",
            "profiles: text\n",
        ] {
            let app = tempfile::tempdir().unwrap();
            plant_provider(app.path(), "bad.yaml", text);
            assert!(detect_stored_records(app.path()).is_err(), "{text}");
        }
    }

    #[test]
    fn an_oversized_or_overfull_provider_config_directory_is_an_unobserved_check() {
        let app = tempfile::tempdir().unwrap();
        plant_provider(
            app.path(),
            "big.yaml",
            &" ".repeat(MAX_PROVIDER_CONFIG_DOCUMENT_BYTES as usize + 1),
        );
        assert!(detect_provider_config_spend_schemas(app.path()).is_err());
        let app = tempfile::tempdir().unwrap();
        for index in 0..=MAX_PROVIDER_CONFIG_DOCUMENTS {
            plant_provider(app.path(), &format!("p{index}.yaml"), "family: x\n");
        }
        assert!(detect_provider_config_spend_schemas(app.path()).is_err());
    }

    #[test]
    fn a_symlinked_provider_config_is_not_followed() {
        let app = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("p.yaml");
        std::fs::write(&target, provider_text(1, 1)).unwrap();
        let dir = app
            .path()
            .join(ryeos_engine::AI_DIR)
            .join(NODE_PROVIDER_CONFIG_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        lillux::create_tree_symlink(&target, &dir.join("link.yaml")).unwrap();
        let observed = detect_provider_config_spend_schemas(app.path());
        assert!(
            !matches!(&observed, Ok(found) if !found.is_empty()),
            "the link target was read"
        );
    }

    #[test]
    fn an_older_provider_tariff_blocks_the_plan() {
        let app = tempfile::tempdir().unwrap();
        plant_provider(app.path(), "old.yaml", &provider_text(1, 2));
        let mut facts = settled();
        facts.stored_records = detect_stored_records(app.path());
        let plan = build_plan(&facts);
        assert_eq!(plan.blockers.len(), 1);
        assert_eq!(plan.blockers[0].kind, "stored_record_schema_refused");
        assert!(plan.blockers[0].detail.contains("provider config tariff"));
    }

    fn refused_record() -> StoredRecordFinding {
        StoredRecordFinding {
            record_kind: "principal pin",
            file: "/srv/node/pin.json".to_owned(),
            found: "ryeos/principal-pin/v1".to_owned(),
            expected: "ryeos/principal-pin/v2".to_owned(),
            cure: "re-pin".to_owned(),
        }
    }

    #[test]
    fn a_refused_stored_record_blocks_the_plan_and_is_reported() {
        let mut facts = settled();
        facts.stored_records = Ok(vec![refused_record()]);
        let plan = build_plan(&facts);
        assert!(plan.steps.is_empty());
        assert_eq!(plan.blockers.len(), 1);
        assert_eq!(plan.blockers[0].kind, "stored_record_schema_refused");
        assert!(plan.blockers[0].detail.contains("ryeos/principal-pin/v1"));
        assert!(plan.blockers[0].detail.contains("ryeos/principal-pin/v2"));
        assert!(plan.blockers[0].detail.contains("re-pin"));
        let finding = first_upgrade_finding(&plan).expect("a refused record is reported");
        assert!(!finding.check_failed);
        assert_eq!(
            upgrade_required_refusal(Path::new("/srv/node"), &finding).code,
            CODE_UPGRADE_REQUIRED
        );
        assert_eq!(blocked_refusal(&plan).code, CODE_PLAN_BLOCKED);
        assert_ne!(digest_of(&facts), digest_of(&settled()));
    }

    #[test]
    fn an_unobserved_stored_record_check_is_a_failed_check_reported_first() {
        let mut facts = settled();
        facts.stored_records = Err("pin is not JSON".to_owned());
        let plan = build_plan(&facts);
        let finding = first_upgrade_finding(&plan).expect("a failed check is reported");
        assert!(finding.check_failed);
        assert_eq!(finding.title, "stored_record_check_failed");
        assert_eq!(
            upgrade_required_refusal(Path::new("/srv/node"), &finding).code,
            CODE_CHECK_FAILED
        );
        assert_eq!(blocked_refusal(&plan).code, CODE_CHECK_FAILED);
    }
}
