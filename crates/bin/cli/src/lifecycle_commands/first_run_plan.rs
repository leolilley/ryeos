//! The plan a first initialization shows before it writes anything: what it
//! chose and where each value came from, then a confirmation.

use super::*;
use ryeos_node::init::ProfilePlanFacts;

/// A signed file the plan names: which bytes and whose key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(super) struct SignedSource {
    pub(super) path: PathBuf,
    pub(super) content_hash: String,
    pub(super) signer: String,
}

impl SignedSource {
    /// The signature line of the file at `path`, already verified by the
    /// caller's own load of it.
    pub(super) fn read(path: &Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let header = text
            .lines()
            .next()
            .and_then(|line| lillux::signature::parse_signature_line(line, "#", None))
            .with_context(|| format!("{} has no signature line", path.display()))?;
        Ok(Self {
            path: path.to_path_buf(),
            content_hash: header.content_hash,
            signer: header.signer_fingerprint,
        })
    }

    fn describe(&self) -> String {
        format!(
            "{}, content sha256 {}, signed by {}",
            self.path.display(),
            self.content_hash,
            self.signer
        )
    }
}

/// Where a value of the plan came from.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "detail")]
pub(super) enum Origin {
    /// A flag the command named.
    Flag(String),
    /// A setting of the init item.
    Item(String),
    /// A field of the profile.
    Profile(String),
    /// Measured on this machine.
    Measured,
}

impl Origin {
    fn describe(&self) -> String {
        match self {
            Self::Flag(flag) => format!("the {flag} flag you gave"),
            Self::Item(setting) => format!("the init item's {setting}"),
            Self::Profile(field) => format!("the profile's {field}"),
            Self::Measured => "measured on this machine".to_owned(),
        }
    }
}

/// What the plan is built from.
pub(super) struct PlanInputs {
    pub(super) item: SignedSource,
    pub(super) profile: (String, Origin),
    pub(super) facts: ProfilePlanFacts,
    pub(super) host_class: (String, Origin),
    pub(super) init_system: lillux::host_floor::InitSystem,
    pub(super) source: (PathBuf, Origin),
}

/// One line of the plan.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(super) struct PlanLine {
    pub(super) label: &'static str,
    pub(super) value: String,
    pub(super) from: Origin,
}

/// The plan a first initialization shows.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(super) struct FirstRunPlan {
    pub(super) item: SignedSource,
    pub(super) profile_file: SignedSource,
    pub(super) lines: Vec<PlanLine>,
    /// Said when the chosen class runs jobs without the node's process
    /// sandbox.
    pub(super) sandbox: Option<String>,
}

const SANDBOX_MODE: &str = "enforce";

impl FirstRunPlan {
    pub(super) fn build(inputs: PlanInputs) -> Self {
        let PlanInputs {
            item,
            profile,
            facts,
            host_class,
            init_system,
            source,
        } = inputs;
        let has_host_service = init_system.has_host_service_adapter();
        let mode = facts.isolation_modes.get(&host_class.0).cloned();
        let mode_field = format!(
            "policies.isolation.policy.host_classes.{}.mode",
            host_class.0
        );
        let supervision = if has_host_service {
            format!(
                "start and stop supervise the node as a {} service once `ryeos node host setup \
                 --confirm` has installed it",
                init_system.name()
            )
        } else {
            "start runs the node as a child of this machine's process tree (a container's \
             entrypoint, for example); nothing restarts it"
                .to_owned()
        };
        let mut lines = vec![
            PlanLine {
                label: "profile",
                value: profile.0,
                from: profile.1,
            },
            PlanLine {
                label: "host service",
                value: init_system.name().to_owned(),
                from: Origin::Measured,
            },
            PlanLine {
                label: "host class",
                value: host_class.0.clone(),
                from: host_class.1,
            },
            PlanLine {
                label: "supervision",
                value: supervision,
                from: Origin::Measured,
            },
            PlanLine {
                label: "bundle source",
                value: source.0.display().to_string(),
                from: source.1,
            },
        ];
        if let Some(sealed) = facts.node_may_be_sealed {
            lines.push(PlanLine {
                label: "whether the node can be sealed",
                value: if sealed { "yes" } else { "no" }.to_owned(),
                from: Origin::Profile("policies.authority_change.node_may_be_sealed".to_owned()),
            });
        }
        let sandbox = (mode.as_deref() != Some(SANDBOX_MODE)).then(|| {
            format!(
                "This node will run its jobs without the node's process sandbox: they run as the \
                 daemon's user, with what that user can reach. This comes from the profile field \
                 {mode_field} ({}).",
                mode.as_deref().unwrap_or("not stated")
            )
        });
        Self {
            item,
            profile_file: SignedSource {
                path: facts.path,
                content_hash: facts.content_hash,
                signer: facts.signer,
            },
            lines,
            sandbox,
        }
    }

    pub(super) fn document(&self) -> crate::tty::Document {
        let mut document = crate::tty::Document::titled("FIRST RUN PLAN");
        let mut plan = crate::tty::Section::named("plan");
        for line in &self.lines {
            plan.rows.push(crate::tty::Row::key_value(
                line.label,
                format!("{} (from {})", line.value, line.from.describe()),
            ));
        }
        document.sections.push(plan);
        document.sections.push(
            crate::tty::Section::named("read from")
                .row("init item", self.item.describe())
                .row("profile", self.profile_file.describe()),
        );
        if let Some(sandbox) = &self.sandbox {
            let mut section = crate::tty::Section::named("sandbox");
            section.rows.push(crate::tty::Row::text(sandbox));
            document.sections.push(section);
        }
        document.hints.push(crate::tty::Hint::new(format!(
            "Every other choice is in the profile file: less {}",
            self.profile_file.path.display()
        )));
        document
    }

    pub(super) fn json(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("the plan serializes")
    }
}

/// What a first initialization does about its plan.
#[derive(Debug)]
pub(super) enum PlanStep {
    /// Not a first initialization: no plan, nothing asked.
    None,
    /// `--confirm-plan` was given.
    Confirmed(FirstRunPlan),
    /// A terminal: show the plan and ask.
    Ask(FirstRunPlan),
    /// No terminal and no `--confirm-plan`: show it and refuse.
    Refuse(FirstRunPlan),
}

/// The step for `args`, building the plan only for a first initialization.
pub(super) fn plan_step(
    args: &InitArgs,
    first_run: bool,
    terminal: bool,
    build: impl FnOnce() -> anyhow::Result<FirstRunPlan>,
) -> anyhow::Result<PlanStep> {
    if !first_run {
        return Ok(PlanStep::None);
    }
    let plan = build()?;
    Ok(if args.confirm_plan {
        PlanStep::Confirmed(plan)
    } else if terminal && !args.json && !args.non_interactive {
        PlanStep::Ask(plan)
    } else {
        PlanStep::Refuse(plan)
    })
}

/// The yes or no a person gives to the plan; anything but yes is no.
pub(super) fn answered_yes(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

#[cfg(test)]
#[path = "first_run_plan_tests.rs"]
mod tests;
