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
/// Refusal code: another apply holds the node's upgrade lock.
pub const CODE_UPGRADE_IN_PROGRESS: &str = ryeos_node::upgrade_lock::CODE_UPGRADE_IN_PROGRESS;

/// Refusal code: `ryeos start` found a pending upgrade the operator must
/// apply first.
pub const CODE_UPGRADE_REQUIRED: &str = "node_upgrade_required";
/// Refusal code: a check could not read what it needs, so no plan can be
/// trusted until the cause is fixed.
pub const CODE_CHECK_FAILED: &str = "node_upgrade_check_failed";

/// Blocker kinds that mean a check itself failed, rather than a finding.
const CHECK_FAILED_KINDS: &[&str] = &["runtime_epoch_unreadable"];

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
    /// The substrate identity the node recorded when it was initialized.
    pub recorded_substrate: Observed<RecordedSubstrate>,
    /// The identity digest of the native binaries now installed.
    pub new_substrate_digest: Observed<String>,
    /// The operator-schema epoch stamped on the runtime store; `None` when
    /// the node has no runtime store yet.
    pub stored_epoch: Observed<Option<u32>>,
    pub current_epoch: u32,
    /// A restart-inhibition record is present (or unreadable).
    pub restart_inhibited: bool,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordedSubstrate {
    pub image_digest: String,
    pub protocol: u32,
    pub node_profile: Option<String>,
    pub host_class: Option<String>,
}

// ── Plan ────────────────────────────────────────────────────────────────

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
    let mut missing = Vec::new();
    let mut value = |flag: &str, given: Option<String>| {
        if given.is_none() {
            missing.push(flag.to_owned());
        }
        argv.push(flag.to_owned());
        argv.push(given.unwrap_or_else(|| MISSING.to_owned()));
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
    setup.missing = missing;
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

    match &facts.bundles {
        Health::Sound => findings.push("installed bundles: verify and load offline".to_owned()),
        Health::NeedsReplacement { reason } => {
            findings.push(format!("installed bundles: need replacement ({reason})"));
            init_reasons.push(format!("bundles need replacement from {source}: {reason}"));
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

    if !init_reasons.is_empty() || replace_policy || replace_substrate {
        let mut argv: Vec<String> = ["ryeos", "init"].iter().map(|p| (*p).to_owned()).collect();
        add_flag(&mut argv, "--non-interactive", None);
        add_flag(&mut argv, "--source", Some(&source));
        add_flag(&mut argv, "--app-root", Some(&app));
        if replace_policy {
            // The replacement installs a named profile for the recorded host
            // class; both come from the identity the node recorded.
            let recorded = facts.recorded_substrate.as_ref().ok();
            match recorded.and_then(|r| r.node_profile.as_deref()) {
                Some(profile) => add_flag(&mut argv, "--node-profile", Some(profile)),
                None => {
                    init_missing.push("--node-profile".to_owned());
                    add_flag(&mut argv, "--node-profile", Some(MISSING));
                }
            }
            if let Some(class) = recorded.and_then(|r| r.host_class.as_deref()) {
                add_flag(&mut argv, "--host-class", Some(class));
            }
            add_flag(&mut argv, "--replace-node-policy-generation", None);
            add_flag(
                &mut argv,
                "--confirm-node-policy-generation-replacement",
                None,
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

    let facts_json = json!({
        "source": source,
        "running": facts.running,
        "host_path": host_path,
        "host_values": host_values,
        "recorded_substrate_digest": facts.recorded_substrate.as_ref().ok().map(|r| r.image_digest.clone()),
        "new_substrate_digest": facts.new_substrate_digest.as_ref().ok(),
        "stored_epoch": facts.stored_epoch.as_ref().ok().cloned().flatten(),
        "current_epoch": facts.current_epoch,
    });

    Plan {
        app_root: facts.app_root.clone(),
        source: facts.source.clone(),
        findings,
        steps,
        blockers,
        facts: facts_json,
        apply_flags,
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
        ryeos_node::LifecycleStatus::NotInitialized { diagnostics } => anyhow::bail!(
            "there is no initialized node at {} to upgrade: {}",
            env.config().app_root.display(),
            diagnostics.message
        ),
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

async fn observe(
    env: &ryeos_node::LocalLifecycleEnv,
    source: PathBuf,
    source_explicit: bool,
    host_flags: HostValues,
) -> Result<Facts> {
    let app_root = env.config().app_root.clone();
    let running = detect_running(env).await?;
    let (host_binding, journal) = detect_host(&app_root);
    Ok(Facts {
        running,
        host_flags,
        host_binding,
        journal,
        bundles: detect_bundles(&app_root),
        policy: detect_policy(&app_root),
        recorded_substrate: detect_recorded_substrate(&app_root),
        new_substrate_digest: detect_new_substrate(&source),
        stored_epoch: detect_stored_epoch(&app_root),
        current_epoch: ryeos_app::runtime_db::RuntimeDb::current_operator_schema_epoch(),
        restart_inhibited: detect_restart_inhibited(&app_root),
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
            "policy generation: does not",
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
    let mut facts = observe(env, source, false, HostValues::default()).await?;
    match check {
        UpgradeCheck::Start => {
            // A node that is already up is the start path's own business.
            if facts.running {
                return Ok(None);
            }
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
    long_about = "Observes a node with read-only detectors and prints the ordered commands that bring it onto the newly installed binaries and bundle tree, with a plan digest. Nothing is changed. Pass the digest back with --confirm to apply the plan: the steps a node user can run (init, execution-history reset, allow-restart, doctor) run in order through their own verbs, and the apply stops at the first step that needs administrator rights, printing it and every later step as exact commands to run; re-run the dry run afterwards, since nothing is remembered between runs. The apply refuses while a daemon is running and never stops or starts one. A plan that resets execution history needs --reset-execution-history; one whose init replaces the policy generation or the substrate identity needs --replace-node-policy-generation or --replace-substrate-identity.",
    no_binary_name = true
)]
struct NodeUpgradeArgs {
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
                step.kind == "init" && carries("--replace-node-policy-generation"),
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
        if let Err(error) = run_step(step, console).await {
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
    let facts = observe(&env, source, args.source.is_some(), host_flags).await?;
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
            (Some(confirmed), false) if Some(confirmed.as_str()) != digest.as_deref() => {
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
            recorded_substrate: Ok(recorded()),
            new_substrate_digest: Ok(OLD_DIGEST.to_owned()),
            stored_epoch: Ok(Some(7)),
            current_epoch: 7,
            restart_inhibited: false,
        }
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
        assert_eq!(plan_lines(&plan, None), vec!["nothing to upgrade"]);
        let mut running = settled();
        running.running = true;
        assert!(build_plan(&running).is_empty());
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
        facts.recorded_substrate = Err("unreadable".to_owned());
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
    fn host_setup_prints_missing_for_each_unsupplied_value() {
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
             --node-processes 8 --controller-reserve-bytes MISSING --controller-oom-score-adj MISSING"
        );
        assert_eq!(
            setup.missing,
            ["--controller-reserve-bytes", "--controller-oom-score-adj"]
        );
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
        facts.recorded_substrate = Err("unreadable".to_owned());
        let plan = build_plan(&facts);
        let refusal = apply_preconditions(&plan, everything_allowed()).unwrap_err();
        assert_eq!(refusal.code, CODE_STEP_INCOMPLETE);
        assert!(refusal.detail.contains("--node-profile"));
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
}
