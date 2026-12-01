//! Setup for a model that runs on this machine.
//!
//! Signed setup offers name a model carried by a bundle the node may not
//! hold yet, and everything setup would fetch to run it. Setup judges each
//! offer against facts it reads locally, with no fetch: the host class the
//! node is bound to, the registries and publishers it already pins, what its
//! node policy admits as download hosts, and the free space where the
//! downloads land. The plan it shows names every fetch; a confirm consents to
//! exactly those.
//!
//! The steps after a confirm are the ordinary ones, in order: pull (staged),
//! a signed apply queued for the next start, a restart, the managed
//! activation job waited to completion, then the managed route for
//! `general`. Which step comes next is read from node state each time, so a
//! setup that stopped part way resumes where it stopped without pulling
//! again.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ryeos_api::handlers::bundle_pull::PullRefusal;
use ryeos_api::registry_pin::RegistryPin;
use ryeos_app::managed_external_content::{ActivationHostNotAdmitted, ActivationHostSite};
use ryeos_directive_definition::{ModelRoutingConfig, SETUP_OFFER_CONFIG_PREFIX, SetupOffer};
use ryeos_node_runtime::node_policy::sections::publication_lane::PublicationLanePolicy;
use serde_json::Value;

pub(crate) const PULL_SERVICE: &str = "service:bundle/pull";
pub(crate) const ACTIVATE_SERVICE: &str = "service:external-content/activate";
pub(crate) const JOB_INSPECT_SERVICE: &str = "service:sync/jobs/inspect";

/// What a finite `spend_usd` does on a route its record does not sign free.
const UNPRICED_SPEND_LINE: &str = "no signed spend tariff: a directive with a finite spend_usd is refused on it; turn, token and duration limits hold";

/// Why setup will not go on with an offer. Every refusal has a stable code
/// and is made before the fetch or write it guards.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum LocalSetupRefusal {
    #[error(
        "setup_registry_not_pinned: no registry is pinned on this node. Setup pulls \
         `{bundle}@{version}` only through a registry this node already pins, and never pins \
         one. Pin the registry that publishes it with `ryeos registry add`, then run `ryeos \
         setup` again"
    )]
    RegistryNotPinned { bundle: String, version: String },
    #[error("{}", registry_choice_message(bundle, version, pinned))]
    RegistryChoiceRequired {
        bundle: String,
        version: String,
        pinned: Vec<String>,
    },
    #[error("{0}")]
    PublisherUnpinned(PullRefusal),
    #[error("{0}")]
    HostNotAdmitted(ActivationHostNotAdmitted),
    #[error(
        "setup_policy_unread: this node's signed policy could not be read ({reason}), so what \
         setup would fetch cannot be checked against it. Nothing was fetched"
    )]
    PolicyUnread { reason: String },
    #[error(
        "{}",
        publication_lane_message(bundle, missing_kinds, missing_facets, entry_kinds, entry_facets)
    )]
    PublicationLaneRefuses {
        bundle: String,
        /// The node-loaded kinds the bundle carries that the lane does not
        /// lift for it.
        missing_kinds: Vec<String>,
        /// The declared facets the lane does not lift for it.
        missing_facets: Vec<String>,
        /// The complete `named_bundles` entry that would admit the bundle:
        /// what the node lifts for it now, with what is missing added.
        entry_kinds: Vec<String>,
        entry_facets: Vec<String>,
    },
    #[error(
        "setup_insufficient_space: the named downloads take up to {required} bytes and the \
         node's filesystem has {available} bytes free. Nothing was fetched"
    )]
    InsufficientSpace { required: u64, available: u64 },
    #[error(
        "setup_free_space_unread: the free space on the node's filesystem could not be read \
         ({reason}). Nothing was fetched"
    )]
    FreeSpaceUnread { reason: String },
    #[error(
        "setup_unnamed_fetch: {detail}. Setup showed every fetch before you confirmed, and this \
         one was not among them. Nothing was applied, activated or routed"
    )]
    UnnamedFetch { detail: String },
    #[error(
        "setup_bundle_version_differs: this node holds `{bundle}` version {held} ({place}); \
         the offer is for version {offered}. Setup takes no other version. Nothing was changed"
    )]
    VersionDiffers {
        bundle: String,
        held: String,
        offered: String,
        place: &'static str,
    },
    #[error(
        "setup_apply_refused: the node refused to apply the staged `{bundle}` ({code}). The \
         stage stays; clear it with `ryeos bundle stage-clear` and run `ryeos setup` again. No \
         model was activated or routed"
    )]
    ApplyRefused { bundle: String, code: String },
    #[error(
        "setup_apply_not_run: the node started without applying the staged `{bundle}`. No model \
         was activated or routed; run `ryeos setup` again"
    )]
    ApplyNotRun { bundle: String },
    #[error(
        "setup_activation_failed: the activation job ended `{state}`: {error}. No route was \
         written; run `ryeos setup` again to retry it"
    )]
    ActivationFailed { state: String, error: String },
    #[error(
        "setup_step_refused: the node refused the {step}: {error}. Nothing past it was done; run \
         `ryeos setup` again once the cause is fixed"
    )]
    StepRefused { step: &'static str, error: String },
    #[error(
        "setup_pull_staged_nothing: the pull finished but this node holds no stage of \
         {bundle}@{version}. Nothing more was fetched"
    )]
    PullStagedNothing { bundle: String, version: String },
    #[error(
        "setup_route_not_managed: {reason}. Setup replaces only a route it wrote itself, so it \
         would refuse to save the new one. Nothing was fetched"
    )]
    RouteNotManaged { reason: String },
    #[error(
        "setup_provider_differs: the installed provider record does not say what the offer \
         said: {detail}. No route was written"
    )]
    ProviderDiffers { detail: String },
    #[error(
        "setup_plan_digest_mismatch: the confirmed plan digest is {confirmed}, and the plan as \
         it stands now has digest {current}. Nothing was done. Read the plan again with `ryeos \
         setup local <offer-id>` and confirm the digest it prints"
    )]
    PlanDigestMismatch { confirmed: String, current: String },
}

fn publication_lane_message(
    bundle: &str,
    missing_kinds: &[String],
    missing_facets: &[String],
    entry_kinds: &[String],
    entry_facets: &[String],
) -> String {
    let mut missing = Vec::new();
    if !missing_kinds.is_empty() {
        missing.push(format!(
            "items of the node-loaded kinds {}",
            missing_kinds.join(", ")
        ));
    }
    if !missing_facets.is_empty() {
        missing.push(format!("the facets {}", missing_facets.join(", ")));
    }
    format!(
        "setup_publication_lane_refuses: this node's publication lane would refuse `{bundle}`: \
         it carries {} that the lane does not lift for it. The entry that would admit it is \
         named_bundles.{bundle} = {{ kinds: [{}], facets: [{}] }} in the node's signed \
         publication_lane policy; only the node's operator can sign it, and setup signs and \
         widens no policy. Nothing was fetched. Once the node starts under that entry, run \
         `ryeos setup` again",
        missing.join(" and "),
        entry_kinds.join(", "),
        entry_facets.join(", "),
    )
}

fn registry_choice_message(bundle: &str, version: &str, pinned: &[String]) -> String {
    format!(
        "setup_registry_choice_required: this node pins {} registries ({}), and setup does not \
         choose between them. Pull the bundle yourself with `ryeos pull {bundle}@{version} \
         --from <registry>`, then run `ryeos setup` again: it continues from the staged bundle",
        pinned.len(),
        pinned.join(", ")
    )
}

impl LocalSetupRefusal {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::RegistryNotPinned { .. } => "setup_registry_not_pinned",
            Self::RegistryChoiceRequired { .. } => "setup_registry_choice_required",
            Self::PublisherUnpinned(refusal) => refusal.code(),
            Self::HostNotAdmitted(_) => {
                ryeos_app::managed_external_content::SOURCE_HOST_NOT_ADMITTED_CODE
            }
            Self::PolicyUnread { .. } => "setup_policy_unread",
            Self::PublicationLaneRefuses { .. } => "setup_publication_lane_refuses",
            Self::InsufficientSpace { .. } => "setup_insufficient_space",
            Self::FreeSpaceUnread { .. } => "setup_free_space_unread",
            Self::UnnamedFetch { .. } => "setup_unnamed_fetch",
            Self::VersionDiffers { .. } => "setup_bundle_version_differs",
            Self::ApplyRefused { .. } => "setup_apply_refused",
            Self::ApplyNotRun { .. } => "setup_apply_not_run",
            Self::ActivationFailed { .. } => "setup_activation_failed",
            Self::StepRefused { .. } => "setup_step_refused",
            Self::PullStagedNothing { .. } => "setup_pull_staged_nothing",
            Self::RouteNotManaged { .. } => "setup_route_not_managed",
            Self::ProviderDiffers { .. } => "setup_provider_differs",
            Self::PlanDigestMismatch { .. } => "setup_plan_digest_mismatch",
        }
    }
}

/// What setup reads about this node to judge an offer, with no fetch.
#[derive(Debug, Clone)]
pub(crate) struct NodeFacts {
    /// The host class the node's verified identity binds, or why it could
    /// not be read.
    pub host_class: Result<String, String>,
    /// The registry pins that verified.
    pub registries: Vec<RegistryPin>,
    /// The signer fingerprints this node trusts.
    pub trusted_signers: BTreeSet<String>,
    /// The download hosts the node policy admits for managed activation.
    pub admitted_hosts: Result<Vec<String>, String>,
    /// The node's sealed publication-lane policy, or why it could not be
    /// read.
    pub publication_lane: Result<PublicationLanePolicy, String>,
    /// Free bytes on the filesystem that holds the node's state.
    pub available_bytes: Result<u64, String>,
}

/// One stage of the offered bundle the node holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StageFact {
    pub tree_digest: String,
    /// The version the staged tree's manifest declares.
    pub version: Option<String>,
    /// The closed code of a refused apply of this stage.
    pub apply_refused: Option<String>,
    pub tree: PathBuf,
}

/// Where the offered bundle stands on this node, read from node state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BundleState {
    /// The installed bundle's root and the version its manifest declares.
    pub installed: Option<(PathBuf, String)>,
    pub stages: Vec<StageFact>,
    /// The stage digests a queued apply names.
    pub queued_applies: Vec<String>,
    /// The provider and model the `general` tier routes to.
    pub general_route: Option<(String, String)>,
    /// The tiers the node's setup-managed route sets now. Saving the new
    /// route replaces that route whole; nothing is merged.
    pub managed_tiers: Vec<String>,
    /// Why the node's route file could not be read as a setup-managed route.
    pub managed_route_unread: Option<String>,
}

/// The next thing setup does for an offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LocalStep {
    /// Pull the bundle by name and exact version.
    Pull,
    /// Check the staged tree against the offer, then queue its apply.
    QueueApply { tree_digest: String, tree: PathBuf },
    /// The apply is queued; restart the node to apply it.
    Restart { tree_digest: String },
    /// The bundle is installed; run the activation job to completion, then
    /// write the route.
    Activate { bundle_root: PathBuf },
    /// `general` already routes to the offered model.
    Done,
}

impl LocalStep {
    fn pulls(&self) -> bool {
        matches!(self, Self::Pull)
    }

    fn restarts(&self) -> bool {
        matches!(
            self,
            Self::Pull | Self::QueueApply { .. } | Self::Restart { .. }
        )
    }
}

/// Read the next step for an offer from where its bundle stands. Nothing
/// here is remembered between runs: a setup that stopped resumes from what
/// the node holds.
pub(crate) fn next_step(
    offer: &SetupOffer,
    state: &BundleState,
) -> Result<LocalStep, LocalSetupRefusal> {
    let bundle = &offer.bundle;
    if let Some((root, version)) = &state.installed {
        if version != &bundle.version {
            return Err(LocalSetupRefusal::VersionDiffers {
                bundle: bundle.name.clone(),
                held: version.clone(),
                offered: bundle.version.clone(),
                place: "installed",
            });
        }
        let routed = state
            .general_route
            .as_ref()
            .is_some_and(|(provider, model)| {
                provider == &offer.provider.id && model == &offer.provider.model
            });
        return Ok(if routed {
            LocalStep::Done
        } else {
            LocalStep::Activate {
                bundle_root: root.clone(),
            }
        });
    }
    let offered: Vec<&StageFact> = state
        .stages
        .iter()
        .filter(|stage| stage.version.as_deref() == Some(bundle.version.as_str()))
        .collect();
    if let Some(stage) = offered.iter().find(|stage| stage.apply_refused.is_none()) {
        if state.queued_applies.contains(&stage.tree_digest) {
            return Ok(LocalStep::Restart {
                tree_digest: stage.tree_digest.clone(),
            });
        }
        return Ok(LocalStep::QueueApply {
            tree_digest: stage.tree_digest.clone(),
            tree: stage.tree.clone(),
        });
    }
    if let Some(stage) = offered.first() {
        return Err(LocalSetupRefusal::ApplyRefused {
            bundle: bundle.name.clone(),
            code: stage.apply_refused.clone().unwrap_or_default(),
        });
    }
    Ok(LocalStep::Pull)
}

/// An offer as setup shows it on this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OfferStatus {
    /// The node may not run the model; the option is absent and this is why.
    Absent { reason: String },
    /// The option is shown, but setup cannot go on with it.
    Refused(LocalSetupRefusal),
    /// The plan, ready to confirm.
    Ready(LocalPlan),
}

/// What a confirm consents to. The lines shown and the digest a
/// non-interactive confirm names are both made from `data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalPlan {
    pub step: LocalStep,
    /// The registry the pull resolves through, when the plan pulls.
    pub registry: Option<RegistryPin>,
    pub data: PlanData,
    pub lines: Vec<String>,
}

/// The schema of the plan data a digest covers.
pub(crate) const PLAN_SCHEMA: &str = "ryeos.setup_local_plan.v1";

/// Everything a confirm consents to, as data: every fetch with its bytes and
/// digest, every host a download may reach, the restart, the route and the
/// tiers that go back to the shipped routing. Free space is shown beside it
/// but is not part of it, since it moves on its own.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct PlanData {
    pub schema: &'static str,
    pub offer_id: String,
    pub bundle: String,
    pub version: String,
    /// The pull, when the plan makes one.
    pub pull: Option<PlannedPull>,
    pub archives: Vec<ryeos_directive_definition::OfferedArchive>,
    pub total_bytes: u64,
    /// Every host the node policy admits for these downloads, including any
    /// the offer does not name: a redirect may reach any of them.
    pub reachable_hosts: Vec<String>,
    /// The hosts the offer expects the downloads to redirect to.
    pub offered_redirect_hosts: Vec<String>,
    pub restart: bool,
    pub route: Option<PlannedRoute>,
    /// Tiers the current managed route sets, other than `general`, that go
    /// back to the shipped routing when the new route replaces it.
    pub tiers_going_back: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct PlannedPull {
    pub registry: String,
    pub registry_url: String,
    pub registry_node_fingerprint: String,
    pub publisher_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct PlannedRoute {
    pub provider: String,
    pub tier: String,
    pub model: String,
    pub context_window: u64,
    pub spend: String,
}

/// The sha256 of the plan data's canonical JSON.
pub(crate) fn plan_digest(data: &PlanData) -> String {
    let value = serde_json::to_value(data).expect("plan data serializes");
    let canonical = lillux::canonical_json(&value).expect("plan data is canonical JSON");
    lillux::sha256_hex(canonical.as_bytes())
}

/// Judge an offer against the node, with no fetch, and build the plan.
pub(crate) fn plan_offer(
    offer_id: &str,
    offer: &SetupOffer,
    facts: &NodeFacts,
    state: &BundleState,
) -> OfferStatus {
    let host_class = match &facts.host_class {
        Ok(host_class) => host_class,
        Err(reason) => {
            return OfferStatus::Absent {
                reason: format!(
                    "this node's host class could not be read ({reason}), and the model runs only on {}",
                    host_class_list(offer)
                ),
            };
        }
    };
    if !offer.admits_host_class(host_class) {
        return OfferStatus::Absent {
            reason: format!(
                "this node is bound to host class `{host_class}`; the model runs only on {}",
                host_class_list(offer)
            ),
        };
    }
    let step = match next_step(offer, state) {
        Ok(step) => step,
        Err(refusal) => return OfferStatus::Refused(refusal),
    };
    let mut data = PlanData {
        schema: PLAN_SCHEMA,
        offer_id: offer_id.to_owned(),
        bundle: offer.bundle.name.clone(),
        version: offer.bundle.version.clone(),
        pull: None,
        archives: Vec::new(),
        total_bytes: 0,
        reachable_hosts: Vec::new(),
        offered_redirect_hosts: Vec::new(),
        restart: false,
        route: None,
        tiers_going_back: Vec::new(),
    };
    if step == LocalStep::Done {
        let lines = plan_lines(offer, &data, None);
        return OfferStatus::Ready(LocalPlan {
            step,
            registry: None,
            data,
            lines,
        });
    }
    if let Some(reason) = &state.managed_route_unread {
        return OfferStatus::Refused(LocalSetupRefusal::RouteNotManaged {
            reason: reason.clone(),
        });
    }
    // The pulled bundle passes the publication lane at stage and again at
    // apply; until it is installed, the lane must already admit it.
    if step.restarts()
        && let Err(refusal) = check_publication_lane(offer, &facts.publication_lane)
    {
        return OfferStatus::Refused(refusal);
    }
    let registry = if step.pulls() {
        let registry = match facts.registries.as_slice() {
            [] => {
                return OfferStatus::Refused(LocalSetupRefusal::RegistryNotPinned {
                    bundle: offer.bundle.name.clone(),
                    version: offer.bundle.version.clone(),
                });
            }
            [only] => only.clone(),
            several => {
                return OfferStatus::Refused(LocalSetupRefusal::RegistryChoiceRequired {
                    bundle: offer.bundle.name.clone(),
                    version: offer.bundle.version.clone(),
                    pinned: several.iter().map(|pin| pin.name.clone()).collect(),
                });
            }
        };
        if !facts
            .trusted_signers
            .contains(&offer.bundle.publisher_fingerprint)
        {
            return OfferStatus::Refused(LocalSetupRefusal::PublisherUnpinned(
                PullRefusal::PublisherUnpinned {
                    fingerprint: offer.bundle.publisher_fingerprint.clone(),
                },
            ));
        }
        Some(registry)
    } else {
        None
    };
    let reachable_hosts = match check_fetch_hosts(offer, &facts.admitted_hosts) {
        Ok(hosts) => hosts,
        Err(refusal) => return OfferStatus::Refused(refusal),
    };
    let available = match check_free_space(offer, &facts.available_bytes) {
        Ok(bytes) => bytes,
        Err(refusal) => return OfferStatus::Refused(refusal),
    };
    data.pull = registry.as_ref().map(|registry| PlannedPull {
        registry: registry.name.clone(),
        registry_url: registry.url.clone(),
        registry_node_fingerprint: registry.node_fingerprint.clone(),
        publisher_fingerprint: offer.bundle.publisher_fingerprint.clone(),
    });
    data.archives = offer.activation.archives.clone();
    data.total_bytes = offer.total_archive_bytes().unwrap_or(u64::MAX);
    data.reachable_hosts = reachable_hosts;
    data.offered_redirect_hosts = offer.activation.redirect_hosts.clone();
    data.restart = step.restarts();
    data.route = Some(PlannedRoute {
        provider: offer.provider.id.clone(),
        tier: ryeos_node::DEFAULT_MODEL_TIER.to_owned(),
        model: offer.provider.model.clone(),
        context_window: offer.provider.context_window,
        spend: offer_spend_line(offer).to_owned(),
    });
    data.tiers_going_back = state
        .managed_tiers
        .iter()
        .filter(|tier| tier.as_str() != ryeos_node::DEFAULT_MODEL_TIER)
        .cloned()
        .collect();
    let lines = plan_lines(offer, &data, Some(available));
    OfferStatus::Ready(LocalPlan {
        step,
        registry,
        data,
        lines,
    })
}

fn host_class_list(offer: &SetupOffer) -> String {
    let classes: Vec<String> = offer
        .host_classes
        .iter()
        .map(|class| format!("`{class}`"))
        .collect();
    format!("a node bound to host class {}", classes.join(" or "))
}

/// Every host a download may reach must be one the node policy admits: the
/// archive hosts as sources, the offer's redirect hosts as redirects. The
/// answer is every host the policy admits, sorted: a redirect may reach any
/// of them, so the plan names them all.
fn check_fetch_hosts(
    offer: &SetupOffer,
    admitted: &Result<Vec<String>, String>,
) -> Result<Vec<String>, LocalSetupRefusal> {
    let admitted = admitted
        .as_ref()
        .map_err(|reason| LocalSetupRefusal::PolicyUnread {
            reason: reason.clone(),
        })?;
    for archive in &offer.activation.archives {
        let host = offer.archive_url_host(&archive.url).map_err(|detail| {
            LocalSetupRefusal::UnnamedFetch {
                detail: format!("archive `{}`: {detail}", archive.id),
            }
        })?;
        if !admitted.contains(&host) {
            return Err(LocalSetupRefusal::HostNotAdmitted(
                ActivationHostNotAdmitted::new(ActivationHostSite::Source, &host),
            ));
        }
    }
    for host in &offer.activation.redirect_hosts {
        if !admitted.contains(host) {
            return Err(LocalSetupRefusal::HostNotAdmitted(
                ActivationHostNotAdmitted::new(ActivationHostSite::Redirect, host),
            ));
        }
    }
    let hosts: BTreeSet<String> = admitted.iter().cloned().collect();
    Ok(hosts.into_iter().collect())
}

/// The offered bundle's needed lifts must be what the node's signed lane
/// policy lifts for that bundle name. Setup only reads the policy.
fn check_publication_lane(
    offer: &SetupOffer,
    lane: &Result<PublicationLanePolicy, String>,
) -> Result<(), LocalSetupRefusal> {
    let lane = lane
        .as_ref()
        .map_err(|reason| LocalSetupRefusal::PolicyUnread {
            reason: reason.clone(),
        })?;
    let grants = lane.grants_for(&offer.bundle.name);
    let granted_facets: BTreeSet<String> = grants
        .facets
        .iter()
        .map(|facet| facet.name().to_owned())
        .collect();
    let missing_kinds: Vec<String> = offer
        .lane_lifts
        .kinds
        .iter()
        .filter(|kind| !grants.kinds.contains(kind))
        .cloned()
        .collect();
    let missing_facets: Vec<String> = offer
        .lane_lifts
        .facets
        .iter()
        .filter(|facet| !granted_facets.contains(*facet))
        .cloned()
        .collect();
    if missing_kinds.is_empty() && missing_facets.is_empty() {
        return Ok(());
    }
    let entry_kinds: BTreeSet<String> = grants
        .kinds
        .iter()
        .chain(&offer.lane_lifts.kinds)
        .cloned()
        .collect();
    let entry_facets: BTreeSet<String> = granted_facets
        .into_iter()
        .chain(offer.lane_lifts.facets.iter().cloned())
        .collect();
    Err(LocalSetupRefusal::PublicationLaneRefuses {
        bundle: offer.bundle.name.clone(),
        missing_kinds,
        missing_facets,
        entry_kinds: entry_kinds.into_iter().collect(),
        entry_facets: entry_facets.into_iter().collect(),
    })
}

/// The named downloads must fit in the free space where they land.
fn check_free_space(
    offer: &SetupOffer,
    available: &Result<u64, String>,
) -> Result<u64, LocalSetupRefusal> {
    let required = offer
        .total_archive_bytes()
        .map_err(|detail| LocalSetupRefusal::UnnamedFetch { detail })?;
    let available = *available
        .as_ref()
        .map_err(|reason| LocalSetupRefusal::FreeSpaceUnread {
            reason: reason.clone(),
        })?;
    if available < required {
        return Err(LocalSetupRefusal::InsufficientSpace {
            required,
            available,
        });
    }
    Ok(available)
}

fn bytes_line(bytes: u64) -> String {
    // Shown exactly, with a rounded size beside it for reading.
    let mebibytes = bytes as f64 / (1024.0 * 1024.0);
    format!("{bytes} bytes ({mebibytes:.1} MiB)")
}

/// The spend line for the offered route.
pub(crate) fn offer_spend_line(offer: &SetupOffer) -> &'static str {
    if offer.provider.signed_free {
        crate::setup::SIGNED_FREE_SPEND_LINE
    } else {
        UNPRICED_SPEND_LINE
    }
}

/// The plan as setup shows it, made from the plan data.
fn plan_lines(offer: &SetupOffer, data: &PlanData, available: Option<u64>) -> Vec<String> {
    let mut lines = vec![format!(
        "{}: runs on this machine, with no key.",
        offer.display_name
    )];
    let Some(route) = &data.route else {
        lines.push(format!(
            "general already routes to {} {}. Nothing to fetch or write.",
            offer.provider.id, offer.provider.model
        ));
        return lines;
    };
    lines.push(String::new());
    lines.push(
        "Every fetch setup makes, made only after you confirm; anything not named here is refused:"
            .to_string(),
    );
    match &data.pull {
        Some(pull) => {
            lines.push(format!(
                "  bundle {}@{} from registry `{}` ({})",
                data.bundle, data.version, pull.registry, pull.registry_url
            ));
            lines.push(format!(
                "    signed by publisher fp:{}, which this node already pins; setup pins nothing",
                pull.publisher_fingerprint
            ));
        }
        None => lines.push(format!(
            "  bundle {}@{}: already pulled; not fetched again",
            data.bundle, data.version
        )),
    }
    for archive in &data.archives {
        lines.push(format!("  archive {}: {}", archive.id, archive.url));
        lines.push(format!(
            "    up to {}, sha256 {}",
            bytes_line(archive.bytes),
            archive.sha256
        ));
    }
    lines.push(format!(
        "  downloads and any redirect may reach only these hosts, every one this node's policy admits: {}",
        data.reachable_hosts.join(", ")
    ));
    if data.offered_redirect_hosts.is_empty() {
        lines.push(
            "    the offer expects no redirect; each archive's digest decides what is kept"
                .to_string(),
        );
    } else {
        lines.push(format!(
            "    the offer expects redirects to {}; each archive's digest decides what is kept",
            data.offered_redirect_hosts.join(", ")
        ));
    }
    match available {
        Some(available) => lines.push(format!(
            "  in all up to {}; {} free on this node",
            bytes_line(data.total_bytes),
            bytes_line(available)
        )),
        None => lines.push(format!("  in all up to {}", bytes_line(data.total_bytes))),
    }
    lines.push(String::new());
    if data.restart {
        lines.push(
            "The node restarts once to apply the bundle, then activates the model. You wait for both."
                .to_string(),
        );
    } else {
        lines.push("The node activates the model; you wait for it.".to_string());
    }
    lines.push(format!("Routes to {}:", route.provider));
    lines.push(format!(
        "  {}: {} - {}",
        route.tier, route.model, route.spend
    ));
    for tier in &data.tiers_going_back {
        lines.push(format!(
            "  {tier}: goes back to the shipped routing; the new route replaces the current one whole"
        ));
    }
    lines
}

/// The pull a confirmed plan makes: the offered name at its exact version,
/// through the registry the plan named.
pub(crate) fn pull_parameters(offer: &SetupOffer, registry: &RegistryPin) -> Value {
    #[allow(unused_mut)]
    let mut parameters = serde_json::json!({
        "source": format!("{}@{}", offer.bundle.name, offer.bundle.version),
        "from": registry.name,
    });
    // A test-support offer pulled from a registry on a loopback address lifts
    // the pull's refusal of internal hosts, for that pull only. The pull's
    // every fetch goes to the registry's own origin, so the lift reaches no
    // other host.
    #[cfg(feature = "test-support")]
    if offer.test_support && is_loopback_registry(&registry.url) {
        parameters["allow_internal"] = Value::Bool(true);
    }
    parameters
}

/// Whether a registry's base URL names a loopback address (127.0.0.0/8 or
/// ::1). A name such as `localhost` is not an address and does not count.
#[cfg(feature = "test-support")]
fn is_loopback_registry(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(bracketed) => match bracketed.split_once(']') {
            Some((host, _)) => host,
            None => return false,
        },
        None => authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host),
    };
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|address| address.is_loopback())
}

/// Check a pulled bundle tree against the offer: its manifest must name the
/// offered bundle and version, and its activation config must name exactly
/// the offered archives.
pub(crate) fn check_pulled_tree(offer: &SetupOffer, tree: &Path) -> Result<(), LocalSetupRefusal> {
    let unnamed = |detail: String| LocalSetupRefusal::UnnamedFetch { detail };
    let manifest = read_yaml(&tree.join(ryeos_engine::AI_DIR).join("manifest.yaml"))
        .map_err(|error| unnamed(format!("the pulled bundle's manifest: {error:#}")))?;
    if manifest.get("name").and_then(Value::as_str) != Some(offer.bundle.name.as_str())
        || manifest.get("version").and_then(Value::as_str) != Some(offer.bundle.version.as_str())
    {
        return Err(unnamed(format!(
            "the pulled bundle is not {}@{}",
            offer.bundle.name, offer.bundle.version
        )));
    }
    let path = tree
        .join(ryeos_engine::AI_DIR)
        .join("config")
        .join(format!("{}.yaml", offer.activation_config_id()));
    let activation = read_yaml(&path).map_err(|error| {
        unnamed(format!(
            "the pulled bundle's activation config `{}`: {error:#}",
            offer.activation.config_ref
        ))
    })?;
    offer.check_activation(&activation).map_err(unnamed)
}

fn read_yaml(path: &Path) -> Result<Value> {
    let source =
        std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    serde_yaml::from_str::<Value>(&source).with_context(|| format!("parse {}", path.display()))
}

/// The bundle version a bundle root's manifest declares.
fn manifest_version(root: &Path) -> Option<String> {
    read_yaml(&root.join(ryeos_engine::AI_DIR).join("manifest.yaml"))
        .ok()?
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

// ── Reading node state ─────────────────────────────────────────────

/// Every verified setup offer the node's bundles carry, by id, and the
/// offers that did not verify, as warnings.
pub(crate) fn discover_setup_offers(
    app_root: &Path,
) -> Result<(Vec<(String, SetupOffer)>, Vec<String>)> {
    let snapshot = crate::node_descriptors::load_verified_snapshot(app_root)
        .context("load verified bundle registrations")?;
    let bundle_roots = crate::effective_metadata::snapshot_bundle_roots(&snapshot);
    let engine =
        crate::effective_metadata::build_effective_item_engine(app_root, None, &bundle_roots)
            .context("build verified setup offer projection")?;
    let mut warnings = Vec::new();
    let ids = crate::setup::verified_config_ids(
        &bundle_roots,
        &format!("config/{SETUP_OFFER_CONFIG_PREFIX}"),
        &mut warnings,
    );
    let mut offers = Vec::new();
    for id in ids {
        let item_ref = format!("config:{SETUP_OFFER_CONFIG_PREFIX}/{id}");
        match crate::effective_metadata::resolve_effective_composed_value(
            app_root, &engine, &item_ref, None,
        ) {
            Ok(Some(value)) => match SetupOffer::from_value(&id, value) {
                Ok(offer) => offers.push((id, offer)),
                Err(error) => warnings.push(error),
            },
            Ok(None) => warnings.push(format!("verified setup offer '{id}' did not resolve")),
            Err(error) => warnings.push(format!(
                "verified setup offer '{id}' failed resolution: {error:#}"
            )),
        }
    }
    Ok((offers, warnings))
}

/// The facts an offer is judged against, read locally.
pub(crate) fn read_node_facts(app_root: &Path) -> NodeFacts {
    let host_class = ryeos_node::load_verified_substrate_identity(app_root)
        .and_then(|identity| identity.bound_host_class().map(str::to_owned))
        .map_err(|error| format!("{error:#}"));
    let registries = ryeos_api::registry_pin::list_registry_pins(app_root)
        .map(|report| report.pins)
        .unwrap_or_default();
    let trusted_signers = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .map(|trust| {
            trust
                .signers()
                .map(|signer| signer.fingerprint.clone())
                .collect()
        })
        .unwrap_or_default();
    let policy = crate::node_descriptors::load_verified_policy_snapshot(app_root)
        .map_err(|error| format!("{error:#}"));
    let publication_lane = policy.as_ref().map_err(Clone::clone).and_then(|policy| {
        policy
            .require::<PublicationLanePolicy>()
            .cloned()
            .map_err(|error| format!("{error:#}"))
    });
    let admitted_hosts = policy
        .map_err(|error| anyhow::anyhow!(error))
        .and_then(|policy| {
            let record = policy.require::<
                ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportPolicyRecord,
            >()?;
            Ok(record
                .managed_activation
                .require_enabled()?
                .allowed_https_hosts
                .clone())
        })
        .map_err(|error| format!("{error:#}"));
    let available_bytes = lillux::PinnedDirectory::open(app_root)
        .and_then(|directory| {
            directory
                .context("the app root is missing")?
                .filesystem_capacity()
        })
        .map(|capacity| capacity.available_bytes)
        .map_err(|error| format!("{error:#}"));
    NodeFacts {
        host_class,
        registries,
        trusted_signers,
        admitted_hosts,
        publication_lane,
        available_bytes,
    }
}

/// Where the offered bundle stands on this node.
pub(crate) fn read_bundle_state(
    app_root: &Path,
    offer: &SetupOffer,
    routing: Option<&ModelRoutingConfig>,
) -> Result<BundleState> {
    let name = &offer.bundle.name;
    let snapshot = crate::node_descriptors::load_verified_snapshot(app_root)
        .context("load verified bundle registrations")?;
    let installed = snapshot
        .bundles
        .iter()
        .find(|record| &record.name == name)
        .map(|record| {
            let version = manifest_version(&record.path).unwrap_or_default();
            (record.path.clone(), version)
        });
    let mut stages = Vec::new();
    if let Some(area) = ryeos_node::bundle_staging::StagingArea::open_if_present(app_root)
        .map_err(|refusal| anyhow::anyhow!("{refusal}"))?
    {
        let node_key =
            ryeos_engine::trust::load_node_verifying_key(app_root).context("load the node key")?;
        for stage in area
            .list(&node_key)
            .map_err(|refusal| anyhow::anyhow!("{refusal}"))?
        {
            if &stage.record.bundle_name != name {
                continue;
            }
            let tree = stage.tree();
            stages.push(StageFact {
                tree_digest: stage.record.tree_digest.clone(),
                version: manifest_version(&tree),
                apply_refused: stage
                    .refusal
                    .as_ref()
                    .map(|marker| marker.code.as_str().to_owned()),
                tree,
            });
        }
    }
    let queued_applies = ryeos_node::offline_operation::deliver::queued_bundle_applies(app_root)?
        .into_iter()
        .filter(|apply| &apply.name == name)
        .map(|apply| apply.staged_digest)
        .collect();
    let general_route = routing
        .and_then(|routing| routing.tiers.get(ryeos_node::DEFAULT_MODEL_TIER))
        .map(|route| (route.provider.clone(), route.model.clone()));
    let (managed_tiers, managed_route_unread) = match ryeos_node::managed_route_tiers(app_root) {
        Ok(tiers) => (tiers, None),
        Err(error) => (Vec::new(), Some(format!("{error:#}"))),
    };
    Ok(BundleState {
        installed,
        stages,
        queued_applies,
        general_route,
        managed_tiers,
        managed_route_unread,
    })
}

/// The job state an activation answer or a job inspection reports.
pub(crate) fn activation_job_state(answer: &Value) -> (Option<String>, Option<String>) {
    let job = answer.get("job").unwrap_or(answer);
    let state = job.get("state").and_then(Value::as_str).map(str::to_owned);
    let job_id = answer
        .get("job_id")
        .or_else(|| job.get("job_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    (state, job_id)
}

/// Whether an activation job state is final, and if so whether it completed.
pub(crate) fn activation_outcome(
    state: &str,
    answer: &Value,
) -> Option<Result<(), LocalSetupRefusal>> {
    match state {
        "completed" => Some(Ok(())),
        "failed" | "cancelled" => {
            let job = answer.get("job").unwrap_or(answer);
            let error = job
                .get("last_error")
                .and_then(Value::as_str)
                .unwrap_or("no error was recorded")
                .to_owned();
            Some(Err(LocalSetupRefusal::ActivationFailed {
                state: state.to_owned(),
                error,
            }))
        }
        _ => None,
    }
}

/// The hosted providers to list beside the offers: each discovered provider
/// record whose id no offer names. A record an offer names is listed once,
/// as the offer, whose steps cover it from not pulled to routed.
pub(crate) fn providers_not_offered(provider_ids: &[&str], offers: &[&SetupOffer]) -> Vec<usize> {
    provider_ids
        .iter()
        .enumerate()
        .filter(|(_, id)| !offers.iter().any(|offer| offer.provider.id == **id))
        .map(|(index, _)| index)
        .collect()
}

// ── Running an offer ───────────────────────────────────────────────

/// Judge one offer against the node as it stands now.
pub(crate) fn judge_offer(
    app_root: &Path,
    offer_id: &str,
    offer: &SetupOffer,
) -> Result<OfferStatus> {
    let routing = crate::setup::discover_verified_providers(app_root)?.routing;
    let facts = read_node_facts(app_root);
    let state = read_bundle_state(app_root, offer, routing.as_ref())?;
    Ok(plan_offer(offer_id, offer, &facts, &state))
}

/// How a run of an offer ended.
#[derive(Debug)]
pub(crate) enum LocalRunEnd {
    /// `general` routes to the offered model.
    Routed,
    /// The plan was not consented to; nothing was done.
    NotConsented,
    /// The person left part way; what ran stays, and setup resumes from it.
    Cancelled,
    /// The node may not run the model.
    Absent(String),
    Refused(LocalSetupRefusal),
}

/// The answer to a plan.
#[derive(Debug)]
pub(crate) enum Consent {
    Given,
    Declined,
    Refused(LocalSetupRefusal),
}

/// What the interactive flow and the non-interactive verb each supply to
/// the shared steps.
pub(crate) trait LocalSetupUi {
    /// Asked once, with the plan, before the first step.
    async fn consent(&mut self, plan: &LocalPlan) -> Result<Consent>;
    fn progress(&mut self, status: &str, detail: Option<&str>) -> Result<()>;
    /// Await a future the person may leave; `None` when they left.
    async fn cancellable<F: std::future::Future>(&mut self, future: F)
    -> Result<Option<F::Output>>;
}

/// Run an offer step by step. Each step is read again from node state
/// before it runs, so a run that stops part way resumes where it stopped.
/// Nothing past the consented plan is fetched, and no route is written
/// unless the activation completed.
pub(crate) async fn run_offer<U: LocalSetupUi>(
    ui: &mut U,
    app_root: &Path,
    offer_id: &str,
    offer: &SetupOffer,
) -> Result<LocalRunEnd> {
    let mut consented = false;
    let mut pulled = false;
    let mut queued = false;
    let mut restarted = false;
    loop {
        let root = app_root.to_path_buf();
        let id = offer_id.to_owned();
        let judged = offer.clone();
        let task = tokio::task::spawn_blocking(move || judge_offer(&root, &id, &judged));
        let Some(status) = ui.cancellable(task).await? else {
            return Ok(LocalRunEnd::Cancelled);
        };
        let plan =
            match status.map_err(|error| anyhow::anyhow!("local model check failed: {error}"))?? {
                OfferStatus::Absent { reason } => return Ok(LocalRunEnd::Absent(reason)),
                OfferStatus::Refused(refusal) => return Ok(LocalRunEnd::Refused(refusal)),
                OfferStatus::Ready(plan) => plan,
            };
        if plan.step == LocalStep::Done {
            return Ok(LocalRunEnd::Routed);
        }
        if !consented {
            match ui.consent(&plan).await? {
                Consent::Given => consented = true,
                Consent::Declined => return Ok(LocalRunEnd::NotConsented),
                Consent::Refused(refusal) => return Ok(LocalRunEnd::Refused(refusal)),
            }
        }
        match plan.step {
            LocalStep::Pull => {
                if pulled {
                    return Ok(LocalRunEnd::Refused(LocalSetupRefusal::PullStagedNothing {
                        bundle: offer.bundle.name.clone(),
                        version: offer.bundle.version.clone(),
                    }));
                }
                let registry = plan
                    .registry
                    .clone()
                    .context("a pull plan names no registry")?;
                let Some(client) = connect(ui, app_root).await? else {
                    return Ok(LocalRunEnd::Cancelled);
                };
                ui.progress(
                    &format!("pulling {}@{}", offer.bundle.name, offer.bundle.version),
                    Some(format!("from registry {}", registry.name).as_str()),
                )?;
                let Some(result) = ui
                    .cancellable(
                        client.execute_service(PULL_SERVICE, pull_parameters(offer, &registry)),
                    )
                    .await?
                else {
                    return Ok(LocalRunEnd::Cancelled);
                };
                if let Err(error) = result {
                    return Ok(LocalRunEnd::Refused(LocalSetupRefusal::StepRefused {
                        step: "pull",
                        error: error.to_string(),
                    }));
                }
                pulled = true;
            }
            LocalStep::QueueApply { tree_digest, tree } => {
                anyhow::ensure!(
                    !queued,
                    "the apply request was queued but the node does not list it"
                );
                if let Err(refusal) = check_pulled_tree(offer, &tree) {
                    return Ok(LocalRunEnd::Refused(refusal));
                }
                ui.progress("queueing the signed apply for the next start", None)?;
                let root = app_root.to_path_buf();
                let name = offer.bundle.name.clone();
                tokio::task::spawn_blocking(move || {
                    crate::lifecycle_bundle_staging::queue_apply_staged(
                        &root,
                        None,
                        &name,
                        &tree_digest,
                        false,
                        None,
                    )
                })
                .await
                .map_err(|error| anyhow::anyhow!("apply request task failed: {error}"))??;
                queued = true;
            }
            LocalStep::Restart { .. } => {
                if restarted {
                    return Ok(LocalRunEnd::Refused(LocalSetupRefusal::ApplyNotRun {
                        bundle: offer.bundle.name.clone(),
                    }));
                }
                ui.progress("restarting the node to apply the bundle", None)?;
                // Not cancellable: a node left stopped part way serves nothing.
                restart_node(app_root).await?;
                restarted = true;
            }
            LocalStep::Activate { bundle_root } => {
                if let Err(refusal) = check_pulled_tree(offer, &bundle_root) {
                    return Ok(LocalRunEnd::Refused(refusal));
                }
                match activate(ui, app_root, offer).await? {
                    None => return Ok(LocalRunEnd::Cancelled),
                    Some(Err(refusal)) => return Ok(LocalRunEnd::Refused(refusal)),
                    Some(Ok(())) => {}
                }
                ui.progress("activation completed", None)?;
                ui.progress("saving the signed route", None)?;
                let root = app_root.to_path_buf();
                let checked = offer.clone();
                let written =
                    tokio::task::spawn_blocking(move || write_offer_route(&root, &checked))
                        .await
                        .map_err(|error| anyhow::anyhow!("model route task failed: {error}"))??;
                return Ok(match written {
                    Ok(()) => LocalRunEnd::Routed,
                    Err(refusal) => LocalRunEnd::Refused(refusal),
                });
            }
            LocalStep::Done => return Ok(LocalRunEnd::Routed),
        }
    }
}

async fn connect<U: LocalSetupUi>(
    ui: &mut U,
    app_root: &Path,
) -> Result<Option<crate::setup::LocalSetupClient>> {
    let Some(client) = ui
        .cancellable(crate::setup::LocalSetupClient::connect(app_root))
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(client.context("connect to the node")?))
}

async fn restart_node(app_root: &Path) -> Result<()> {
    let controller = ryeos_node::LifecycleController::from_env(
        ryeos_node::LocalLifecycleEnv::load(Some(app_root.to_path_buf()))?,
    );
    // A node draining work may take longer than the default stop wait.
    controller
        .stop(ryeos_node::StopOptions {
            force: false,
            timeout: std::time::Duration::from_secs(120),
        })
        .await
        .context("stop the node to apply the bundle")?;
    controller
        .start()
        .await
        .context("start the node to apply the bundle")?;
    Ok(())
}

/// Submit the offer's activation and wait for its job to end. `None` when
/// the person left the wait; the job keeps running on the node.
async fn activate<U: LocalSetupUi>(
    ui: &mut U,
    app_root: &Path,
    offer: &SetupOffer,
) -> Result<Option<Result<(), LocalSetupRefusal>>> {
    let Some(client) = connect(ui, app_root).await? else {
        return Ok(None);
    };
    ui.progress(
        "activating the model",
        Some("downloads the named archives; leaving leaves the job running"),
    )?;
    let Some(submitted) = ui
        .cancellable(client.execute_service(
            ACTIVATE_SERVICE,
            serde_json::json!({
                "activation_ref": offer.activation.config_ref,
                "mode": "online",
            }),
        ))
        .await?
    else {
        return Ok(None);
    };
    let mut answer = match submitted {
        Ok(answer) => answer,
        Err(error) => {
            return Ok(Some(Err(LocalSetupRefusal::StepRefused {
                step: "activation",
                error: error.to_string(),
            })));
        }
    };
    loop {
        let (state, job_id) = activation_job_state(&answer);
        let state = state.unwrap_or_default();
        if let Some(outcome) = activation_outcome(&state, &answer) {
            return Ok(Some(outcome));
        }
        let job_id = job_id.context("the activation answer names no job")?;
        ui.progress(
            &format!("activation {state}"),
            Some("leaving leaves the job running; `ryeos setup` picks it up again"),
        )?;
        if ui
            .cancellable(tokio::time::sleep(std::time::Duration::from_secs(2)))
            .await?
            .is_none()
        {
            return Ok(None);
        }
        let Some(next) = ui
            .cancellable(
                client
                    .execute_service(JOB_INSPECT_SERVICE, serde_json::json!({ "job_id": job_id })),
            )
            .await?
        else {
            return Ok(None);
        };
        answer = next.map_err(|error| anyhow::anyhow!("inspect the activation job: {error}"))?;
    }
}

/// Write the managed route for `general` to the offered model, once the
/// installed provider record says what the offer said. The new route
/// replaces the current managed route whole.
pub(crate) fn write_offer_route(
    app_root: &Path,
    offer: &SetupOffer,
) -> Result<Result<(), LocalSetupRefusal>> {
    let catalog = crate::setup::discover_verified_providers(app_root)?;
    let checked = match catalog.configs.get(&offer.provider.id) {
        Some(config) => offer.check_provider(config),
        None => Err(format!(
            "no verified provider record `{}` is installed",
            offer.provider.id
        )),
    };
    if let Err(detail) = checked {
        return Ok(Err(LocalSetupRefusal::ProviderDiffers { detail }));
    }
    ryeos_node::persist_default_model_route(&ryeos_node::PersistModelRouteOptions {
        app_root: app_root.to_path_buf(),
        provider_id: offer.provider.id.clone(),
        routes: vec![ryeos_node::ManagedTierRoute {
            tier: ryeos_node::DEFAULT_MODEL_TIER.to_string(),
            model_name: offer.provider.model.clone(),
            context_window: offer.provider.context_window,
        }],
    })?;
    Ok(Ok(()))
}

// ── The non-interactive verb ───────────────────────────────────────

/// What `ryeos setup local` does with a plan and the digest it was given.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ConfirmDecision {
    /// No digest: print the plan and its digest, and do nothing.
    ShowOnly,
    /// The digest is the plan's: run it.
    Run,
    /// The digest is not the plan's: nothing is done.
    Refuse(LocalSetupRefusal),
}

pub(crate) fn decide_confirm(plan: &LocalPlan, confirmed: Option<&str>) -> ConfirmDecision {
    let Some(confirmed) = confirmed else {
        return ConfirmDecision::ShowOnly;
    };
    let current = plan_digest(&plan.data);
    if confirmed == current {
        ConfirmDecision::Run
    } else {
        ConfirmDecision::Refuse(LocalSetupRefusal::PlanDigestMismatch {
            confirmed: confirmed.to_owned(),
            current,
        })
    }
}

/// The verb's side of the shared steps: consent is the confirmed digest
/// matching the plan as it stands when the steps begin; progress goes to
/// standard error; nothing is cancellable.
struct VerbUi {
    confirmed: String,
}

impl LocalSetupUi for VerbUi {
    async fn consent(&mut self, plan: &LocalPlan) -> Result<Consent> {
        Ok(match decide_confirm(plan, Some(self.confirmed.as_str())) {
            ConfirmDecision::Run => Consent::Given,
            ConfirmDecision::Refuse(refusal) => Consent::Refused(refusal),
            ConfirmDecision::ShowOnly => Consent::Declined,
        })
    }

    fn progress(&mut self, status: &str, detail: Option<&str>) -> Result<()> {
        match detail {
            Some(detail) => eprintln!("setup: {status} ({detail})"),
            None => eprintln!("setup: {status}"),
        }
        Ok(())
    }

    async fn cancellable<F: std::future::Future>(
        &mut self,
        future: F,
    ) -> Result<Option<F::Output>> {
        Ok(Some(future.await))
    }
}

/// `ryeos setup local <offer-id> [--confirm-plan <digest>]`.
pub(crate) async fn run_local_verb(
    app_root: PathBuf,
    offer_id: String,
    confirm_plan: Option<String>,
    json: bool,
) -> Result<()> {
    let root = app_root.clone();
    let id = offer_id.clone();
    let (offer, status) = tokio::task::spawn_blocking(move || -> Result<_> {
        let (offers, warnings) = discover_setup_offers(&root)?;
        let offer = offers
            .into_iter()
            .find(|(candidate, _)| candidate == &id)
            .map(|(_, offer)| offer)
            .with_context(|| {
                format!(
                    "setup_offer_unknown: this node's bundles carry no verified setup offer `{id}`{}",
                    if warnings.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", warnings.join("; "))
                    }
                )
            })?;
        let status = judge_offer(&root, &id, &offer)?;
        Ok((offer, status))
    })
    .await
    .map_err(|error| anyhow::anyhow!("setup offer task failed: {error}"))??;
    let plan = match status {
        OfferStatus::Absent { reason } => anyhow::bail!("setup_offer_absent: {reason}"),
        OfferStatus::Refused(refusal) => anyhow::bail!("{refusal}"),
        OfferStatus::Ready(plan) => plan,
    };
    let digest = plan_digest(&plan.data);
    match decide_confirm(&plan, confirm_plan.as_deref()) {
        ConfirmDecision::ShowOnly => {
            if json {
                crate::tty::write_json(&serde_json::json!({
                    "status": "plan",
                    "offer_id": offer_id,
                    "plan": plan.data,
                    "digest": digest,
                    "lines": plan.lines,
                }))?;
            } else {
                println!("{}", plan.lines.join("\n"));
                println!();
                println!("plan digest: {digest}");
                println!(
                    "Nothing was done. To go on: ryeos setup local {offer_id} --confirm-plan {digest}"
                );
            }
            return Ok(());
        }
        ConfirmDecision::Refuse(refusal) => anyhow::bail!("{refusal}"),
        ConfirmDecision::Run => {}
    }
    let controller = ryeos_node::LifecycleController::from_env(
        ryeos_node::LocalLifecycleEnv::load(Some(app_root.clone()))?,
    );
    controller
        .start()
        .await
        .context("start the node for setup")?;
    let mut ui = VerbUi {
        confirmed: digest.clone(),
    };
    match run_offer(&mut ui, &app_root, &offer_id, &offer).await? {
        LocalRunEnd::Routed => {
            if json {
                crate::tty::write_json(&serde_json::json!({
                    "status": "routed",
                    "offer_id": offer_id,
                    "provider": offer.provider.id,
                    "model": offer.provider.model,
                    "tier": ryeos_node::DEFAULT_MODEL_TIER,
                }))?;
            } else {
                println!(
                    "general routes to {} {}",
                    offer.provider.id, offer.provider.model
                );
            }
            Ok(())
        }
        LocalRunEnd::NotConsented => anyhow::bail!("setup stopped before any step"),
        LocalRunEnd::Cancelled => anyhow::bail!("setup stopped part way; run it again to resume"),
        LocalRunEnd::Absent(reason) => anyhow::bail!("setup_offer_absent: {reason}"),
        LocalRunEnd::Refused(refusal) => anyhow::bail!("{refusal}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFFER: &str = include_str!(
        "../../../../bundles/directive/.ryeos/config/ryeos-runtime/setup-offers/qwen3-0.6b-cpu-2048.yaml"
    );
    const ACTIVATION: &str = include_str!(
        "../../../../bundles/local-inference/.ryeos/config/ryeos-runtime/qwen3-0.6b-cpu-2048-activation.yaml"
    );
    const MANIFEST: &str = include_str!("../../../../bundles/local-inference/.ryeos/manifest.yaml");
    const OFFER_4096: &str = include_str!(
        "../../../../bundles/directive/.ryeos/config/ryeos-runtime/setup-offers/qwen3-0.6b-cpu-4096.yaml"
    );

    fn offer() -> SetupOffer {
        SetupOffer::from_value("fixture", serde_yaml::from_str::<Value>(OFFER).unwrap()).unwrap()
    }

    fn registry(name: &str) -> RegistryPin {
        RegistryPin {
            name: name.to_owned(),
            url: format!("https://{name}.example"),
            node_fingerprint: "a".repeat(64),
        }
    }

    /// A local node that pins one registry and the offer's publisher, admits
    /// the standard download hosts and has plenty of room.
    /// A publication-lane policy as the shipped profiles carry it, with the
    /// given kinds lifted for the given bundles.
    fn lane_lifting(entries: &[(&str, &Vec<String>)]) -> PublicationLanePolicy {
        use ryeos_node_runtime::node_policy::sections::publication_lane::NamedBundleLane;
        PublicationLanePolicy {
            schema: 1,
            admit_activations: vec!["invoked".to_owned()],
            liftable_facets: [
                "bundle_events",
                "item_authoring",
                "owns_namespaces",
                "project_snapshots",
                "runtime_vault",
            ]
            .map(String::from)
            .to_vec(),
            named_bundles: entries
                .iter()
                .map(|(bundle, kinds)| {
                    (
                        (*bundle).to_owned(),
                        NamedBundleLane {
                            kinds: (*kinds).clone(),
                            facets: Vec::new(),
                        },
                    )
                })
                .collect(),
        }
    }

    fn facts(offer: &SetupOffer) -> NodeFacts {
        NodeFacts {
            host_class: Ok("local".to_owned()),
            registries: vec![registry("home")],
            trusted_signers: [offer.bundle.publisher_fingerprint.clone()].into(),
            admitted_hosts: Ok(vec![
                "github.com".to_owned(),
                "release-assets.githubusercontent.com".to_owned(),
                "releases.openai.com".to_owned(),
            ]),
            publication_lane: Ok(lane_lifting(&[(
                offer.bundle.name.as_str(),
                &offer.lane_lifts.kinds,
            )])),
            available_bytes: Ok(1 << 40),
        }
    }

    fn ready(status: OfferStatus) -> LocalPlan {
        match status {
            OfferStatus::Ready(plan) => plan,
            other => panic!("expected a plan, got {other:?}"),
        }
    }

    fn refused(status: OfferStatus) -> LocalSetupRefusal {
        match status {
            OfferStatus::Refused(refusal) => refusal,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn setup_offers_a_local_model_from_its_offer_record() {
        let offer = offer();
        let plan = ready(plan_offer(
            "fixture",
            &offer,
            &facts(&offer),
            &BundleState::default(),
        ));
        assert_eq!(plan.step, LocalStep::Pull);
        assert_eq!(
            plan.registry.as_ref().map(|pin| pin.name.as_str()),
            Some("home")
        );
        let text = plan.lines.join("\n");
        // Everything shown comes from the offer record: the bundle and its
        // publisher, each archive with its bytes and digest, the redirect
        // host, the route and its spend line.
        assert!(
            text.contains(&format!(
                "bundle {}@{} from registry `home` (https://home.example)",
                offer.bundle.name, offer.bundle.version
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!("fp:{}", offer.bundle.publisher_fingerprint)),
            "{text}"
        );
        assert_eq!(offer.activation.archives.len(), 4);
        for archive in &offer.activation.archives {
            assert!(text.contains(&archive.url), "{text}");
            assert!(text.contains(&archive.sha256), "{text}");
            assert!(text.contains(&format!("{} bytes", archive.bytes)), "{text}");
        }
        assert!(
            text.contains("the offer expects redirects to release-assets.githubusercontent.com"),
            "{text}"
        );
        assert!(text.contains("restarts once"), "{text}");
        assert!(
            plan.lines.iter().any(|line| line
                == &format!(
                    "  general: {} - spend limits work: this model is signed free, a run settles at $0; turn, token and duration limits hold",
                    offer.provider.model
                )),
            "{text}"
        );
        assert_eq!(
            pull_parameters(&offer, plan.registry.as_ref().unwrap()),
            serde_json::json!({
                "source": format!("{}@{}", offer.bundle.name, offer.bundle.version),
                "from": "home",
            })
        );
    }

    #[test]
    fn an_unpinned_publisher_is_refused_and_nothing_is_pinned() {
        let offer = offer();
        let mut facts = facts(&offer);
        facts.trusted_signers.clear();
        let before = facts.trusted_signers.clone();
        let refusal = refused(plan_offer(
            "fixture",
            &offer,
            &facts,
            &BundleState::default(),
        ));
        assert_eq!(refusal.code(), "publication_publisher_unpinned");
        assert_eq!(
            refusal,
            LocalSetupRefusal::PublisherUnpinned(PullRefusal::PublisherUnpinned {
                fingerprint: offer.bundle.publisher_fingerprint.clone(),
            })
        );
        let message = refusal.to_string();
        // The fingerprint is shown as data; the pin command is not filled in.
        assert!(
            message.contains(&format!("fp:{}", offer.bundle.publisher_fingerprint)),
            "{message}"
        );
        assert!(
            message.contains("--from <PUBLISHER_TRUST.toml>"),
            "{message}"
        );
        assert_eq!(facts.trusted_signers, before);
    }

    #[test]
    fn no_pinned_registry_is_refused_before_any_fetch() {
        let offer = offer();
        let mut facts = facts(&offer);
        facts.registries.clear();
        let refusal = refused(plan_offer(
            "fixture",
            &offer,
            &facts,
            &BundleState::default(),
        ));
        assert_eq!(refusal.code(), "setup_registry_not_pinned");
        assert!(refusal.to_string().contains("never pins"), "{refusal}");

        facts.registries = vec![registry("one"), registry("two")];
        let refusal = refused(plan_offer(
            "fixture",
            &offer,
            &facts,
            &BundleState::default(),
        ));
        assert_eq!(refusal.code(), "setup_registry_choice_required");
        assert!(refusal.to_string().contains("one, two"), "{refusal}");
    }

    #[test]
    fn a_missing_version_is_the_pulls_exact_refusal_and_leaves_setup_at_the_pull() {
        let offer = offer();
        // The pull names one exact version; the registry's index resolves
        // only that version and refuses any other before a record is fetched.
        let parameters = pull_parameters(&offer, &registry("home"));
        assert_eq!(
            parameters["source"],
            format!("{}@{}", offer.bundle.name, offer.bundle.version)
        );
        let index = ryeos_engine::trust::ServedIndex {
            body: ryeos_engine::trust::PublicationIndexBody {
                schema: String::new(),
                node_fingerprint: "a".repeat(64),
                sequence: 1,
                generated_at: String::new(),
                valid_until: String::new(),
                entries: vec![ryeos_engine::trust::IndexEntry {
                    lane: ryeos_engine::trust::IndexLane::Publication,
                    id: "0".repeat(32),
                    record_hash: "0".repeat(64),
                    name: offer.bundle.name.clone(),
                    version: "0.0.9".to_owned(),
                    publisher: offer.bundle.publisher_fingerprint.clone(),
                    requires: Vec::new(),
                    not_after: String::new(),
                }],
            },
            body_hash: String::new(),
            node_signature: String::new(),
        };
        let error = index
            .resolve(&offer.bundle.name, &offer.bundle.version)
            .unwrap_err();
        assert_eq!(error.code(), "index_unknown_version");
        // A refused pull stages nothing, so setup is still at the pull.
        assert_eq!(
            next_step(&offer, &BundleState::default()).unwrap(),
            LocalStep::Pull
        );
        // A stage of another version is not the offer's and is not applied.
        let other = BundleState {
            stages: vec![StageFact {
                tree_digest: "b".repeat(64),
                version: Some("0.0.9".to_owned()),
                apply_refused: None,
                tree: PathBuf::from("/nonexistent"),
            }],
            ..BundleState::default()
        };
        assert_eq!(next_step(&offer, &other).unwrap(), LocalStep::Pull);
    }

    /// A pulled tree holding the offered bundle's manifest and the given
    /// activation config.
    fn pulled_tree(activation: &str) -> tempfile::TempDir {
        let tree = tempfile::tempdir().unwrap();
        let ai = tree.path().join(ryeos_engine::AI_DIR);
        std::fs::create_dir_all(ai.join("config/ryeos-runtime")).unwrap();
        std::fs::write(ai.join("manifest.yaml"), MANIFEST).unwrap();
        std::fs::write(
            ai.join("config/ryeos-runtime/qwen3-0.6b-cpu-2048-activation.yaml"),
            activation,
        )
        .unwrap();
        tree
    }

    #[test]
    fn a_pulled_activation_that_differs_from_the_offer_is_refused_and_nothing_is_written() {
        let offer = offer();
        check_pulled_tree(&offer, pulled_tree(ACTIVATION).path()).expect("the offer's own tree");

        let moved = ACTIVATION.replacen("https://github.com/", "https://releases.openai.com/", 1);
        let tree = pulled_tree(&moved);
        let before = std::fs::read_dir(tree.path().join(".ryeos"))
            .unwrap()
            .count();
        let refusal = check_pulled_tree(&offer, tree.path()).unwrap_err();
        assert_eq!(refusal.code(), "setup_unnamed_fetch");
        assert!(
            refusal.to_string().contains("Nothing was applied"),
            "{refusal}"
        );
        // The check reads the tree and writes nothing beside it.
        assert_eq!(
            std::fs::read_dir(tree.path().join(".ryeos"))
                .unwrap()
                .count(),
            before
        );
        // The step stays at queueing the apply: nothing was queued.
        let state = BundleState {
            stages: vec![StageFact {
                tree_digest: "c".repeat(64),
                version: Some(offer.bundle.version.clone()),
                apply_refused: None,
                tree: tree.path().to_path_buf(),
            }],
            ..BundleState::default()
        };
        assert!(matches!(
            next_step(&offer, &state).unwrap(),
            LocalStep::QueueApply { .. }
        ));
    }

    #[test]
    fn too_little_free_space_for_the_named_downloads_is_refused() {
        let offer = offer();
        let total = offer.total_archive_bytes().unwrap();
        let mut facts = facts(&offer);
        facts.available_bytes = Ok(total - 1);
        let refusal = refused(plan_offer(
            "fixture",
            &offer,
            &facts,
            &BundleState::default(),
        ));
        assert_eq!(
            refusal,
            LocalSetupRefusal::InsufficientSpace {
                required: total,
                available: total - 1,
            }
        );
        assert_eq!(refusal.code(), "setup_insufficient_space");
        facts.available_bytes = Ok(total);
        ready(plan_offer(
            "fixture",
            &offer,
            &facts,
            &BundleState::default(),
        ));
    }

    #[test]
    fn a_download_host_the_node_policy_does_not_admit_is_refused() {
        let offer = offer();
        let mut facts = facts(&offer);
        facts.admitted_hosts = Ok(vec!["github.com".to_owned()]);
        let refusal = refused(plan_offer(
            "fixture",
            &offer,
            &facts,
            &BundleState::default(),
        ));
        assert_eq!(refusal.code(), "managed_activation_host_not_admitted");
        assert!(
            refusal
                .to_string()
                .contains("release-assets.githubusercontent.com"),
            "{refusal}"
        );
    }

    #[test]
    fn the_option_is_absent_on_a_node_whose_host_class_does_not_admit_it() {
        let offer = offer();
        for class in ["hosted", "hosted_enforced"] {
            let mut facts = facts(&offer);
            facts.host_class = Ok(class.to_owned());
            match plan_offer("fixture", &offer, &facts, &BundleState::default()) {
                OfferStatus::Absent { reason } => {
                    assert!(reason.contains(&format!("`{class}`")), "{reason}");
                    assert!(reason.contains("`local`"), "{reason}");
                }
                other => panic!("{class}: expected absence, got {other:?}"),
            }
        }
        let mut facts = facts(&offer);
        facts.host_class = Err("no verified completion".to_owned());
        assert!(matches!(
            plan_offer("fixture", &offer, &facts, &BundleState::default()),
            OfferStatus::Absent { .. }
        ));
    }

    #[test]
    fn setup_resumes_from_the_step_the_node_reached_without_pulling_again() {
        let offer = offer();
        let digest = "d".repeat(64);
        let stage = StageFact {
            tree_digest: digest.clone(),
            version: Some(offer.bundle.version.clone()),
            apply_refused: None,
            tree: PathBuf::from("/stage/tree"),
        };
        // Staged, apply not queued: queue it; no pull.
        let mut state = BundleState {
            stages: vec![stage.clone()],
            ..BundleState::default()
        };
        assert_eq!(
            next_step(&offer, &state).unwrap(),
            LocalStep::QueueApply {
                tree_digest: digest.clone(),
                tree: PathBuf::from("/stage/tree"),
            }
        );
        // Queued, node not restarted yet: restart.
        state.queued_applies.push(digest.clone());
        assert_eq!(
            next_step(&offer, &state).unwrap(),
            LocalStep::Restart {
                tree_digest: digest.clone()
            }
        );
        // A resumed plan names no pull and needs no registry or publisher
        // pin, since the bundle is already here.
        let mut no_pins = facts(&offer);
        no_pins.registries.clear();
        no_pins.trusted_signers.clear();
        let plan = ready(plan_offer("fixture", &offer, &no_pins, &state));
        assert!(plan.registry.is_none());
        assert!(
            plan.lines
                .iter()
                .any(|line| line.contains("already pulled; not fetched again")),
            "{:#?}",
            plan.lines
        );
        // Installed, activation not finished or route not written: activate
        // (the job is idempotent), then route.
        let installed = BundleState {
            installed: Some((PathBuf::from("/bundles/x"), offer.bundle.version.clone())),
            ..BundleState::default()
        };
        assert_eq!(
            next_step(&offer, &installed).unwrap(),
            LocalStep::Activate {
                bundle_root: PathBuf::from("/bundles/x")
            }
        );
        // Routed: done, and nothing is fetched.
        let routed = BundleState {
            general_route: Some((offer.provider.id.clone(), offer.provider.model.clone())),
            ..installed.clone()
        };
        assert_eq!(next_step(&offer, &routed).unwrap(), LocalStep::Done);
        let mut cramped = facts(&offer);
        cramped.available_bytes = Ok(0);
        assert_eq!(
            ready(plan_offer("fixture", &offer, &cramped, &routed)).step,
            LocalStep::Done
        );
        // A refused apply stops with its code; another installed version is
        // not taken.
        let refused_stage = BundleState {
            stages: vec![StageFact {
                apply_refused: Some("tree_digest_mismatch".to_owned()),
                ..stage
            }],
            ..BundleState::default()
        };
        assert_eq!(
            next_step(&offer, &refused_stage).unwrap_err().code(),
            "setup_apply_refused"
        );
        let other_version = BundleState {
            installed: Some((PathBuf::from("/bundles/x"), "9.9.9".to_owned())),
            ..BundleState::default()
        };
        assert_eq!(
            next_step(&offer, &other_version).unwrap_err().code(),
            "setup_bundle_version_differs"
        );
    }

    #[test]
    fn a_failed_activation_job_writes_no_route() {
        let answer = serde_json::json!({
            "status": "found",
            "job": {"job_id": "external-activation:x", "state": "failed", "last_error": "digest mismatch"},
        });
        let (state, job_id) = activation_job_state(&answer);
        assert_eq!(state.as_deref(), Some("failed"));
        assert_eq!(job_id.as_deref(), Some("external-activation:x"));
        let outcome = activation_outcome("failed", &answer).unwrap().unwrap_err();
        assert_eq!(outcome.code(), "setup_activation_failed");
        assert!(outcome.to_string().contains("No route was written"));
        assert!(activation_outcome("running", &answer).is_none());
        assert!(activation_outcome("retryable", &answer).is_none());
        assert!(activation_outcome("completed", &answer).unwrap().is_ok());
    }

    #[test]
    fn the_plan_names_every_host_the_node_policy_admits_for_the_downloads() {
        let offer = offer();
        let facts = facts(&offer);
        let plan = ready(plan_offer(
            "fixture",
            &offer,
            &facts,
            &BundleState::default(),
        ));
        let mut admitted = facts.admitted_hosts.clone().unwrap();
        admitted.sort();
        // Hosts the offer does not name are listed too: a redirect may reach
        // any host the policy admits, so consent covers them all.
        assert!(admitted.contains(&"releases.openai.com".to_owned()));
        assert_eq!(plan.data.reachable_hosts, admitted);
        let text = plan.lines.join("\n");
        assert!(
            text.contains(&format!(
                "every one this node's policy admits: {}",
                admitted.join(", ")
            )),
            "{text}"
        );
    }

    #[test]
    fn the_plan_names_the_managed_tiers_that_go_back_to_the_shipped_routing() {
        let offer = offer();
        let state = BundleState {
            managed_tiers: vec!["general".to_owned(), "high".to_owned()],
            ..BundleState::default()
        };
        let plan = ready(plan_offer("fixture", &offer, &facts(&offer), &state));
        assert_eq!(plan.data.tiers_going_back, vec!["high".to_owned()]);
        assert!(
            plan.lines.iter().any(|line| line
                == "  high: goes back to the shipped routing; the new route replaces the current one whole"),
            "{:#?}",
            plan.lines
        );
        // `general` is the tier the new route writes; it is not listed as
        // going back.
        assert!(
            !plan
                .lines
                .iter()
                .any(|line| line.starts_with("  general: goes back")),
            "{:#?}",
            plan.lines
        );
        // A route file setup did not write is refused before any fetch.
        let unmanaged = BundleState {
            managed_route_unread: Some("not a managed route".to_owned()),
            ..BundleState::default()
        };
        assert_eq!(
            refused(plan_offer("fixture", &offer, &facts(&offer), &unmanaged)).code(),
            "setup_route_not_managed"
        );
    }

    #[test]
    fn a_provider_record_an_offer_names_is_listed_once_as_the_offer() {
        let offer = offer();
        let ids = ["anthropic", offer.provider.id.as_str(), "zai"];
        assert_eq!(providers_not_offered(&ids, &[&offer]), vec![0, 2]);
        assert_eq!(providers_not_offered(&ids, &[]), vec![0, 1, 2]);
    }

    #[test]
    fn without_a_confirmed_digest_the_verb_only_shows_the_plan() {
        let offer = offer();
        let plan = ready(plan_offer(
            "fixture",
            &offer,
            &facts(&offer),
            &BundleState::default(),
        ));
        assert_eq!(decide_confirm(&plan, None), ConfirmDecision::ShowOnly);
        let digest = plan_digest(&plan.data);
        assert_eq!(digest.len(), 64);
        assert_eq!(
            decide_confirm(&plan, Some(digest.as_str())),
            ConfirmDecision::Run
        );
    }

    #[test]
    fn a_wrong_plan_digest_is_refused_and_nothing_is_written() {
        let offer = offer();
        let state = BundleState::default();
        let plan = ready(plan_offer("fixture", &offer, &facts(&offer), &state));
        let wrong = "0".repeat(64);
        match decide_confirm(&plan, Some(wrong.as_str())) {
            ConfirmDecision::Refuse(refusal) => {
                assert_eq!(refusal.code(), "setup_plan_digest_mismatch");
                assert!(
                    refusal.to_string().contains("Nothing was done"),
                    "{refusal}"
                );
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        // The refusal is decided from the plan alone, before any step: the
        // node state the plan was read from is as it was.
        assert_eq!(state, BundleState::default());
        assert_eq!(next_step(&offer, &state).unwrap(), LocalStep::Pull);
    }

    #[test]
    fn the_plan_digest_changes_when_any_plan_field_changes() {
        let offer = offer();
        let base = ready(plan_offer(
            "fixture",
            &offer,
            &facts(&offer),
            &BundleState::default(),
        ))
        .data;
        let digest = plan_digest(&base);
        assert_eq!(plan_digest(&base.clone()), digest, "the digest is stable");
        let mut changes: Vec<(&str, PlanData)> = Vec::new();
        let mut changed = base.clone();
        changed.offer_id.push('x');
        changes.push(("offer_id", changed));
        let mut changed = base.clone();
        changed.version.push('x');
        changes.push(("version", changed));
        let mut changed = base.clone();
        changed.pull.as_mut().unwrap().registry_url.push('x');
        changes.push(("pull.registry_url", changed));
        let mut changed = base.clone();
        changed.pull.as_mut().unwrap().publisher_fingerprint = "b".repeat(64);
        changes.push(("pull.publisher_fingerprint", changed));
        let mut changed = base.clone();
        changed.pull = None;
        changes.push(("pull", changed));
        let mut changed = base.clone();
        changed.archives[0].url.push('x');
        changes.push(("archives.url", changed));
        let mut changed = base.clone();
        changed.archives[1].bytes += 1;
        changes.push(("archives.bytes", changed));
        let mut changed = base.clone();
        changed.archives[2].sha256 = "c".repeat(64);
        changes.push(("archives.sha256", changed));
        let mut changed = base.clone();
        changed.total_bytes += 1;
        changes.push(("total_bytes", changed));
        let mut changed = base.clone();
        changed.reachable_hosts.push("example.org".to_owned());
        changes.push(("reachable_hosts", changed));
        let mut changed = base.clone();
        changed.offered_redirect_hosts.clear();
        changes.push(("offered_redirect_hosts", changed));
        let mut changed = base.clone();
        changed.restart = !changed.restart;
        changes.push(("restart", changed));
        let mut changed = base.clone();
        changed.route.as_mut().unwrap().model.push('x');
        changes.push(("route.model", changed));
        let mut changed = base.clone();
        changed.route.as_mut().unwrap().context_window += 1;
        changes.push(("route.context_window", changed));
        let mut changed = base.clone();
        changed.route.as_mut().unwrap().spend.push('x');
        changes.push(("route.spend", changed));
        let mut changed = base.clone();
        changed.tiers_going_back.push("high".to_owned());
        changes.push(("tiers_going_back", changed));
        for (field, changed) in changes {
            assert_ne!(plan_digest(&changed), digest, "{field}");
        }
    }

    fn loopback_test_offer() -> SetupOffer {
        let mut offer = offer();
        offer.test_support = true;
        offer
    }

    fn pinned_at(url: &str) -> RegistryPin {
        RegistryPin {
            name: "home".to_owned(),
            url: url.to_owned(),
            node_fingerprint: "a".repeat(64),
        }
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn a_test_support_pull_lifts_the_internal_refusal_only_for_a_loopback_registry() {
        let test_offer = loopback_test_offer();
        for loopback in [
            "https://127.0.0.1:9443",
            "http://127.0.0.1:9443",
            "https://[::1]:9443",
        ] {
            assert_eq!(
                pull_parameters(&test_offer, &pinned_at(loopback))["allow_internal"],
                Value::Bool(true),
                "{loopback}"
            );
        }
        for other in [
            "https://registry.example.test",
            "https://10.0.0.1:9443",
            "https://192.168.1.2",
            "https://localhost:9443",
        ] {
            assert!(
                pull_parameters(&test_offer, &pinned_at(other))
                    .get("allow_internal")
                    .is_none(),
                "{other}"
            );
        }
        // An ordinary offer never lifts it, even on loopback.
        assert!(
            pull_parameters(&offer(), &pinned_at("https://127.0.0.1:9443"))
                .get("allow_internal")
                .is_none()
        );
    }

    #[cfg(not(feature = "test-support"))]
    #[test]
    fn a_production_build_never_lifts_the_internal_refusal_for_setup() {
        let offer = loopback_test_offer();
        assert!(
            pull_parameters(&offer, &pinned_at("https://127.0.0.1:9443"))
                .get("allow_internal")
                .is_none()
        );
    }

    #[test]
    fn setup_on_an_unlifted_lane_is_refused_before_any_fetch() {
        let offer = offer();
        let mut facts = facts(&offer);
        // The shipped profiles lift nothing for any named bundle.
        facts.publication_lane = Ok(lane_lifting(&[]));
        facts.publication_lane.as_ref().unwrap().validate().unwrap();
        let refusal = refused(plan_offer(
            "fixture",
            &offer,
            &facts,
            &BundleState::default(),
        ));
        assert_eq!(refusal.code(), "setup_publication_lane_refuses");
        // The refusal comes before the registry is chosen: no plan, no pull
        // parameters, nothing to fetch from the registry or the archive host.
        facts.registries.clear();
        assert_eq!(
            refused(plan_offer(
                "fixture",
                &offer,
                &facts,
                &BundleState::default()
            ))
            .code(),
            "setup_publication_lane_refuses",
            "the lane is checked before the registry"
        );
        // A staged bundle not yet applied still needs the lane at apply.
        let staged = BundleState {
            stages: vec![StageFact {
                tree_digest: "e".repeat(64),
                version: Some(offer.bundle.version.clone()),
                apply_refused: None,
                tree: PathBuf::from("/stage/tree"),
            }],
            ..BundleState::default()
        };
        assert_eq!(
            refused(plan_offer("fixture", &offer, &facts, &staged)).code(),
            "setup_publication_lane_refuses"
        );
    }

    #[test]
    fn the_lane_refusal_names_the_exact_entry_the_operator_would_sign() {
        let offer = offer();
        assert_eq!(offer.lane_lifts.kinds, vec!["config", "worker"]);
        let mut facts = facts(&offer);
        // The node already lifts `config` and an unrelated kind for the
        // bundle: the entry it would need keeps those and adds `worker`.
        let held = vec!["config".to_owned(), "theme".to_owned()];
        facts.publication_lane = Ok(lane_lifting(&[(offer.bundle.name.as_str(), &held)]));
        let refusal = refused(plan_offer(
            "fixture",
            &offer,
            &facts,
            &BundleState::default(),
        ));
        assert_eq!(
            refusal,
            LocalSetupRefusal::PublicationLaneRefuses {
                bundle: offer.bundle.name.clone(),
                missing_kinds: vec!["worker".to_owned()],
                missing_facets: Vec::new(),
                entry_kinds: vec!["config".to_owned(), "theme".to_owned(), "worker".to_owned()],
                entry_facets: Vec::new(),
            }
        );
        let message = refusal.to_string();
        assert!(
            message.contains(&format!(
                "named_bundles.{} = {{ kinds: [config, theme, worker], facets: [] }}",
                offer.bundle.name
            )),
            "{message}"
        );
        assert!(
            message.contains("setup signs and widens no policy"),
            "{message}"
        );
        assert!(message.contains("Nothing was fetched"), "{message}");
    }

    #[test]
    fn a_lifted_lane_passes_the_check() {
        let offer = offer();
        let facts = facts(&offer);
        let plan = ready(plan_offer(
            "fixture",
            &offer,
            &facts,
            &BundleState::default(),
        ));
        assert_eq!(plan.step, LocalStep::Pull);
        // Once installed, the lane is the installed bundle's concern; setup
        // does not ask again.
        let mut unlifted = facts.clone();
        unlifted.publication_lane = Ok(lane_lifting(&[]));
        let installed = BundleState {
            installed: Some((PathBuf::from("/bundles/x"), offer.bundle.version.clone())),
            ..BundleState::default()
        };
        assert!(matches!(
            ready(plan_offer("fixture", &offer, &unlifted, &installed)).step,
            LocalStep::Activate { .. }
        ));
    }

    /// The kind that owns each `.ryeos` item directory, with its activation,
    /// read from every kind schema the workspace bundles ship: the data the
    /// node's kind registry answers the lane check from.
    fn shipped_kind_lookup()
    -> std::collections::BTreeMap<String, (String, ryeos_engine::kind_registry::Activation)> {
        let bundles = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
        let mut lookup = std::collections::BTreeMap::new();
        for bundle in std::fs::read_dir(&bundles).unwrap() {
            let kinds = bundle.unwrap().path().join(".ryeos/node/engine/kinds");
            let Ok(entries) = std::fs::read_dir(&kinds) else {
                continue;
            };
            for kind in entries {
                let kind = kind.unwrap().path();
                let name = kind.file_name().unwrap().to_string_lossy().into_owned();
                let schema = kind.join(format!("{name}.kind-schema.yaml"));
                let Ok(source) = std::fs::read_to_string(&schema) else {
                    continue;
                };
                let value: Value = serde_yaml::from_str(&source).unwrap();
                let directory = value["location"]["directory"]
                    .as_str()
                    .unwrap_or_else(|| panic!("{} names no directory", schema.display()))
                    .to_owned();
                let activation = match value["activation"].as_str() {
                    Some("invoked") => ryeos_engine::kind_registry::Activation::Invoked,
                    None | Some("node_loaded") => {
                        ryeos_engine::kind_registry::Activation::NodeLoaded
                    }
                    Some(other) => panic!("{}: unknown activation {other}", schema.display()),
                };
                lookup.insert(directory, (name, activation));
            }
        }
        lookup
    }

    #[test]
    fn every_offer_names_the_lane_lifts_its_bundle_needs() {
        let lookup = shipped_kind_lookup();
        let kind_in_directory = |directory: &str| lookup.get(directory).cloned();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles")
            .join(offer().bundle.name);
        let manifest = ryeos_bundle::manifest::parse_manifest(&root, &offer().bundle.name)
            .expect("the offered bundle's manifest");
        let needed =
            ryeos_bundle::lane::lane_lifts_needed_in_tree(&root, &kind_in_directory, &manifest)
                .expect("the offered bundle's tree");
        let needed_kinds: Vec<String> = needed.kinds.into_iter().collect();
        let needed_facets: Vec<String> = needed
            .facets
            .into_iter()
            .map(|facet| facet.name().to_owned())
            .collect();
        for source in [OFFER, OFFER_4096] {
            let offer =
                SetupOffer::from_value("fixture", serde_yaml::from_str::<Value>(source).unwrap())
                    .unwrap();
            assert_eq!(
                offer.lane_lifts.kinds, needed_kinds,
                "{}",
                offer.provider.id
            );
            assert_eq!(
                offer.lane_lifts.facets, needed_facets,
                "{}",
                offer.provider.id
            );
        }
        // What the lane refuses without a lift is what the offer names: the
        // tree passes under exactly those grants and fails without them.
        let lifted = ryeos_bundle::lane::LaneGrants {
            invoked: true,
            kinds: needed_kinds.clone(),
            facets: Vec::new(),
        };
        for path in walk(&root.join(".ryeos")) {
            let relative = format!(
                ".ryeos/{}",
                path.strip_prefix(root.join(".ryeos")).unwrap().display()
            );
            let context = ryeos_bundle::lane::LaneContext {
                kind_in_directory: &kind_in_directory,
                manifest: &manifest,
                grants: &lifted,
            };
            ryeos_bundle::lane::refuse_lane_path(&relative, &context)
                .unwrap_or_else(|refusal| panic!("{relative}: {refusal}"));
        }
        // Without the lift, the lane refuses the bundle.
        let unlifted = ryeos_bundle::lane::LaneGrants::invoked_only();
        let refused = walk(&root.join(".ryeos")).into_iter().any(|path| {
            let relative = format!(
                ".ryeos/{}",
                path.strip_prefix(root.join(".ryeos")).unwrap().display()
            );
            ryeos_bundle::lane::refuse_lane_path(
                &relative,
                &ryeos_bundle::lane::LaneContext {
                    kind_in_directory: &kind_in_directory,
                    manifest: &manifest,
                    grants: &unlifted,
                },
            )
            .is_err()
        });
        assert!(refused, "the offered bundle passes the lane with no lift");
    }

    fn walk(root: &std::path::Path) -> Vec<PathBuf> {
        let mut files = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(current) = pending.pop() {
            for entry in std::fs::read_dir(&current).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        files
    }
}
