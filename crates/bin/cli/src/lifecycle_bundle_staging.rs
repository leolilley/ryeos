//! `ryeos node bundle-staging apply` and `apply-plan`: the request builders
//! for the signed offline operations that activate one staged bundle, or the
//! stages of a pull's plan in order.
//!
//! The command signs the request with this machine's client key and queues
//! it in the node's inbox; it applies nothing. The daemon applies it at its
//! next start, before any other startup check, and the receipt (applied or
//! refused, with its closed code) is read with
//! `ryeos node offline-operation list`. A bundle is activated only by the
//! local operator: a key holding a delegated grant cannot sign this operation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Parser;
use ryeos_node::offline_operation::bundle_apply::{
    ApplyMode, BundleApplyStagedArguments, BundleApplyStagedPlanArguments, PlanStage,
    bundle_set_after, bundle_set_after_plan, installed_bundle_names,
};
use ryeos_node::offline_operation::deliver::{
    Accepted, DeliveryError, accept_local, local_facts_report,
};
use ryeos_node::offline_operation::facts::MANDATORY_FACTS;
use ryeos_node::offline_operation::sign::{SignDraft, sign_request_now, signer_authority};
use ryeos_node::offline_operation::table::lookup;
use serde_json::{Value, json};

use crate::lifecycle_commands::parse_or_render_help;

use ryeos_node::offline_operation::bundle_apply_plan::{
    APPLY_STAGED_OPERATION as OPERATION, APPLY_STAGED_PLAN_OPERATION as PLAN_OPERATION,
};

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node bundle-staging apply",
    about = "Queue the signed request that activates a staged bundle at the node's next start",
    long_about = "Signs a `node.bundle.apply-staged` request with this machine's client key and queues it. Nothing is applied now. At its next start the node reads the stage, verifies its node-signed record and evidence, copies the tree into its own install staging directory, recomputes the tree digest on that copy, verifies the bundle's signers against its trust store as it stands then, installs it by the same path as `bundle install`, checks the digest again after the tree is in place, and removes the stage. The request pins the bundle set that results, so a bundle installed or removed in between refuses it. A refusal is a receipt with a closed code (see `ryeos node offline-operation list`), the stage stays and shows as apply_refused to the operator, and the node boots without the bundle. The node judges the signing key's grant: only a key holding the operation's exact scope can queue it. A stage that will not be applied is removed while the node runs with `ryeos bundle stage-clear`. With `--now` the command then stops the node gracefully within `--wait-secs` (running threads get their grace and are recovered at restart, as on any `ryeos stop`), starts it so its startup applies the request, and prints the receipt; a node that does not stop in time, or does not start, is left with the request queued and the command exits non-zero.",
    no_binary_name = true,
    disable_help_flag = true
)]
pub(crate) struct ApplyArgs {
    /// The bundle's name, as `bundle list` shows it for the stage.
    #[arg(long)]
    name: String,

    /// The stage's tree digest, as `bundle list` shows it (64 lowercase hex).
    #[arg(long)]
    digest: String,

    /// Install over an installed bundle of that name. Without it an installed
    /// name is refused.
    #[arg(long)]
    replace: bool,

    /// The operator signing key (PKCS#8 PEM). Defaults to the operator key
    /// under the app root.
    #[arg(long)]
    signing_key: Option<PathBuf>,

    /// How long the request stays valid, in minutes. Defaults to the node's
    /// recorded default; at most its recorded maximum.
    #[arg(long)]
    lifetime_minutes: Option<u32>,

    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Apply now: queue the request, stop the node, start it so its startup
    /// applies the request, and print the receipt. The node is stopped
    /// gracefully, as `ryeos stop` does: running threads are given their
    /// grace and the rest are recovered when the node restarts; they are not
    /// waited for or named. A node that is already stopped is only started.
    #[arg(long, conflicts_with = "json")]
    now: bool,

    /// With --now: how long to wait for the node to stop, in seconds.
    /// Defaults to 60; at most 600.
    #[arg(long, requires = "now", value_parser = clap::value_parser!(u64).range(1..=600))]
    wait_secs: Option<u64>,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

pub async fn run_apply(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<ApplyArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    if args.now {
        // Before anything is queued or stopped: a start that would refuse
        // must not follow a stop.
        crate::lifecycle_commands::refuse_start_if_blocked(args.app_root.clone(), console).await?;
    }
    let installed = installed_bundle_names(&app_root)?;
    let arguments = BundleApplyStagedArguments {
        mode: ApplyMode::NextStart,
        name: args.name.clone(),
        staged_digest: args.digest.clone(),
        replace: args.replace,
        expected_bundle_set: bundle_set_after(&installed, &args.name, &args.digest)?,
    };
    arguments.validate()?;
    let accepted = sign_and_queue(
        &app_root,
        args.signing_key.clone(),
        args.lifetime_minutes,
        OPERATION,
        serde_json::to_value(&arguments)?,
    )?;

    if args.json {
        return crate::tty::write_json(&json!({
            "status": "queued",
            "operation": accepted.operation,
            "request_digest": accepted.request_digest,
            "ledger_head": accepted.ledger_head,
            "already_queued": accepted.already_queued,
            "name": arguments.name,
            "staged_digest": arguments.staged_digest,
            "replace": arguments.replace,
            "expected_bundle_set": arguments.expected_bundle_set,
        }))
        .map_err(Into::into);
    }
    let mut banner = crate::tty::StatusBanner::new(
        crate::tty::Tone::Good,
        if accepted.already_queued {
            "ALREADY QUEUED"
        } else {
            "QUEUED"
        },
    );
    banner.detail = Some(
        "nothing is installed yet; the node applies the request at its next start and records a receipt, applied or refused"
            .to_owned(),
    );
    banner.rows = vec![
        crate::tty::Row::key_value("bundle", arguments.name.clone()),
        crate::tty::Row::key_value("stage", arguments.staged_digest.clone()),
        crate::tty::Row::key_value("replace", arguments.replace.to_string()),
        crate::tty::Row::key_value("request", accepted.request_digest.clone()),
    ];
    console.status(&banner)?;
    if args.now {
        apply_now(
            &app_root,
            args.wait_secs.unwrap_or(DEFAULT_WAIT_SECS),
            &accepted.request_digest,
            console,
        )
        .await?;
    }
    Ok(())
}

const DEFAULT_WAIT_SECS: u64 = 60;

/// Stop the node, start it so its own startup applies the queued request, and
/// print what the node recorded for it. The node is not drained of running
/// threads: its graceful stop gives each a grace and restart recovery takes
/// the rest, as on any `ryeos stop`.
async fn apply_now(
    app_root: &Path,
    wait_secs: u64,
    request_digest: &str,
    console: &crate::tty::Console,
) -> Result<()> {
    let root = app_root.display().to_string();
    let stop_argv = [
        "--app-root".to_owned(),
        root.clone(),
        "--timeout-secs".to_owned(),
        wait_secs.to_string(),
    ];
    if let Err(error) = crate::lifecycle_commands::run_stop_command(&stop_argv, console).await {
        return Err(stop_failure(error, wait_secs, request_digest));
    }
    let start_argv = ["--app-root".to_owned(), root];
    crate::lifecycle_commands::run_start_command(&start_argv, console)
        .await
        .with_context(|| {
            format!(
                "the node stopped but did not start; the request {request_digest} stays queued and applies at the next successful start"
            )
        })?;
    let report = ryeos_node::offline_operation::deliver::local_status_report(app_root)?;
    let outcome = request_outcome(&report, request_digest);
    let (tone, title) = match &outcome {
        RequestOutcome::Receipt { refused: false, .. } => (crate::tty::Tone::Good, "APPLIED"),
        RequestOutcome::Receipt { refused: true, .. } => (crate::tty::Tone::Warn, "REFUSED"),
        RequestOutcome::Refused { .. } => (crate::tty::Tone::Warn, "NOT APPLIED"),
        RequestOutcome::StillQueued => (crate::tty::Tone::Warn, "STILL QUEUED"),
    };
    let mut banner = crate::tty::StatusBanner::new(tone, title);
    banner
        .rows
        .push(crate::tty::Row::key_value("request", request_digest));
    match &outcome {
        RequestOutcome::Receipt {
            outcome,
            code,
            recorded_at,
            ..
        } => {
            banner
                .rows
                .push(crate::tty::Row::key_value("outcome", outcome.clone()));
            if let Some(code) = code {
                banner
                    .rows
                    .push(crate::tty::Row::key_value("code", code.clone()));
            }
            banner.rows.push(crate::tty::Row::key_value(
                "recorded at",
                recorded_at.clone(),
            ));
        }
        RequestOutcome::Refused { reason } => {
            banner
                .rows
                .push(crate::tty::Row::key_value("reason", reason.clone()));
        }
        RequestOutcome::StillQueued => {
            banner.detail = Some(
                "the node started without applying the request; see `ryeos node offline-operation list`"
                    .to_owned(),
            );
        }
    }
    console.status(&banner)?;
    match outcome {
        RequestOutcome::Receipt { refused: false, .. } => Ok(()),
        RequestOutcome::Receipt { code, .. } => bail!(
            "the node refused the apply request: {}",
            code.as_deref().unwrap_or("no code recorded")
        ),
        RequestOutcome::Refused { reason } => {
            bail!("the node did not apply the request: {reason}")
        }
        RequestOutcome::StillQueued => bail!("the node started without applying the request"),
    }
}

/// The failure of the stop that `--now` runs. A stop that timed out asked the
/// node to stop (a supervised node stays down until `ryeos start`) and may
/// still be shutting down; any other failure is shown as the stop gave it.
/// The request stays queued either way.
fn stop_failure(error: anyhow::Error, wait_secs: u64, request_digest: &str) -> anyhow::Error {
    if format!("{error:#}").contains(ryeos_node::stop::GRACEFUL_STOP_TIMEOUT) {
        return error.context(format!(
            "the node was asked to stop and had not stopped after {wait_secs}s; it may still be shutting down, and a supervised node stays down until `ryeos start` (check `ryeos status`); the request {request_digest} stays queued and applies at the node's next start"
        ));
    }
    error.context(format!(
        "the request {request_digest} stays queued and applies at the node's next start"
    ))
}

/// What a node's status report says about one request.
#[derive(Debug, PartialEq, Eq)]
enum RequestOutcome {
    /// The node recorded a receipt; `refused` when the operation's result is a
    /// refusal or a plan stopped part-way.
    Receipt {
        outcome: String,
        code: Option<String>,
        recorded_at: String,
        refused: bool,
    },
    /// The node refused the request before applying it and recorded why.
    Refused { reason: String },
    /// The request is still in the inbox.
    StillQueued,
}

fn request_outcome(report: &Value, request_digest: &str) -> RequestOutcome {
    let items = |field: &str| {
        report
            .get(field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|item| {
                item.get("request_digest").and_then(Value::as_str) == Some(request_digest)
            })
            .collect::<Vec<_>>()
    };
    if let Some(receipt) = items("receipts").into_iter().next_back() {
        let text = |field: &str| {
            receipt
                .get(field)
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let outcome = text("outcome").unwrap_or_else(|| "unknown".to_owned());
        let code = text("code");
        return RequestOutcome::Receipt {
            refused: code.is_some() || outcome != "applied",
            outcome,
            code,
            recorded_at: text("recorded_at").unwrap_or_default(),
        };
    }
    if let Some(refusal) = items("refusals").into_iter().next_back() {
        let reason = refusal
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("no reason recorded");
        return RequestOutcome::Refused {
            reason: reason.to_owned(),
        };
    }
    RequestOutcome::StillQueued
}

/// Sign `arguments` for `operation` with this machine's client key and
/// queue the request in the node's inbox.
fn sign_and_queue(
    app_root: &Path,
    signing_key: Option<PathBuf>,
    lifetime_minutes: Option<u32>,
    operation: &str,
    arguments: Value,
) -> Result<Accepted> {
    let key_path = crate::lifecycle_offline_operation::client_key_path(
        Some(app_root.to_path_buf()),
        signing_key,
    )?;
    let key = lillux::crypto::load_signing_key(&key_path)
        .with_context(|| format!("load the signing key {}", key_path.display()))?;
    let signer = lillux::signature::compute_fingerprint(&key.public_key());

    let report = local_facts_report(app_root, Some(&signer))?;
    let grant = signer_authority(&report, &signer)?;
    let node_fingerprint = report
        .get("node_fingerprint")
        .and_then(Value::as_str)
        .context("the node's facts do not name the node")?
        .to_owned();
    let spec =
        lookup(operation).with_context(|| format!("this build has no `{operation}` operation"))?;
    let facts = report
        .get("facts")
        .and_then(Value::as_object)
        .context("the node's facts report has no `facts` object")?;
    let mut pins = BTreeMap::new();
    for fact in MANDATORY_FACTS.iter().chain(spec.preconditions) {
        let value = facts
            .get(*fact)
            .and_then(Value::as_str)
            .with_context(|| format!("the node's facts do not report `{fact}`"))?;
        pins.insert((*fact).to_owned(), value.to_owned());
    }
    let delivery = sign_request_now(
        SignDraft {
            node_fingerprint,
            operation: operation.to_owned(),
            arguments,
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            pins,
            limits: ryeos_node::offline_operation::limits::from_report(&report)?,
            lifetime_minutes,
            grant,
        },
        &key,
    )?;
    accept_local(app_root, &delivery.request, &BTreeMap::new()).map_err(|error| match error {
        DeliveryError::Refused(refusal) => {
            anyhow::anyhow!("the node refused the request: {refusal}")
        }
        DeliveryError::Failed(error) => error.context("queue the request"),
    })
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node bundle-staging apply-plan",
    about = "Queue the signed request that activates the stages of a pull's plan, in order, at the node's next start",
    long_about = "Signs a `node.bundle.apply-staged-plan` request with this node's operator key and queues it. Nothing is applied now. Give one `--stage` per bundle of the plan in the order `ryeos pull <bundle>@<version>` listed them, dependencies first: each as `<name>:<tree digest>:<record hash>`, from the pull's `stages` (`bundle_name`, `tree_digest`, `record_hash`). A stage from `ryeos pull <bundle>@<version> --replace true` is an update of the publication-lane bundle the node holds under that name: name it again with `--replace <name>` so the signed stage states `replace`, and add `--allow-rollback <name>` only to let a version that does not order above the installed one through (it needs `--replace` for the same name, and lifts only that version order). Every other stage is signed with replace and allow_rollback both false. At its next start the node applies each stage by the same path as `node bundle-staging apply`, in order. The request pins the bundle set the whole plan leaves, so a bundle installed or removed in between refuses it. A stage that is refused stops the plan: the stages before it stay installed, it and the stages after it stay staged, and the receipt is `partially_applied` with the refusal (see `ryeos node offline-operation list`). Only the node's own operator key can sign this operation.",
    no_binary_name = true,
    disable_help_flag = true
)]
pub(crate) struct ApplyPlanArgs {
    /// One stage of the plan, as `<name>:<tree digest>:<record hash>`; repeat
    /// it for each bundle, dependencies first.
    #[arg(long = "stage", required = true)]
    stages: Vec<String>,

    /// Name of a `--stage` bundle that replaces the installed
    /// publication-lane bundle of that name; repeat it for each such stage.
    /// A stage not named here is signed with replace false.
    #[arg(long = "replace")]
    replace: Vec<String>,

    /// Name of a replacing `--stage` bundle whose version may order below the
    /// installed one; it needs `--replace` for the same name. A stage not
    /// named here is signed with allow_rollback false.
    #[arg(long = "allow-rollback")]
    allow_rollback: Vec<String>,

    /// The operator signing key (PKCS#8 PEM). Defaults to the operator key
    /// under the app root.
    #[arg(long)]
    signing_key: Option<PathBuf>,

    /// How long the request stays valid, in minutes. Defaults to the node's
    /// recorded default; at most its recorded maximum.
    #[arg(long)]
    lifetime_minutes: Option<u32>,

    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

/// The stages `--stage` gave, each stating replace and allow_rollback as the
/// operator named it: `replace` and `allow_rollback` list stage names, and a
/// name that is not a stage, is listed twice, or asks for allow_rollback
/// without replace is refused rather than ignored.
fn plan_stages(
    stages: &[String],
    replace: &[String],
    allow_rollback: &[String],
) -> Result<Vec<PlanStage>> {
    let mut bundles = stages
        .iter()
        .map(String::as_str)
        .map(parse_stage)
        .collect::<Result<Vec<_>>>()?;
    for (flag, names) in [("--replace", replace), ("--allow-rollback", allow_rollback)] {
        let mut seen = std::collections::BTreeSet::new();
        for name in names {
            if !seen.insert(name.as_str()) {
                bail!("`{flag} {name}` is given twice");
            }
            if !bundles.iter().any(|stage| &stage.name == name) {
                bail!("`{flag} {name}` names no `--stage` bundle");
            }
        }
    }
    for stage in &mut bundles {
        stage.replace = replace.contains(&stage.name);
        stage.allow_rollback = allow_rollback.contains(&stage.name);
        if stage.allow_rollback && !stage.replace {
            bail!(
                "`--allow-rollback {}` needs `--replace {}`: a rollback is a kind of update",
                stage.name,
                stage.name
            );
        }
    }
    Ok(bundles)
}

/// One `--stage` value: `<name>:<tree digest>:<record hash>`.
fn parse_stage(text: &str) -> Result<PlanStage> {
    let mut parts = text.split(':');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(name), Some(digest), Some(record_hash), None) => Ok(PlanStage {
            name: name.to_owned(),
            staged_digest: digest.to_owned(),
            record_hash: record_hash.to_owned(),
            replace: false,
            allow_rollback: false,
        }),
        _ => bail!("`--stage {text}` is not `<name>:<tree digest>:<record hash>`"),
    }
}

pub fn run_apply_plan(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<ApplyPlanArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    let bundles = plan_stages(&args.stages, &args.replace, &args.allow_rollback)?;
    let installed = installed_bundle_names(&app_root)?;
    let pairs: Vec<(&str, &str)> = bundles
        .iter()
        .map(|stage| (stage.name.as_str(), stage.staged_digest.as_str()))
        .collect();
    let expected_bundle_set = bundle_set_after_plan(&installed, &pairs)?;
    let arguments = BundleApplyStagedPlanArguments {
        bundles,
        expected_bundle_set,
    };
    arguments.validate()?;
    let accepted = sign_and_queue(
        &app_root,
        args.signing_key.clone(),
        args.lifetime_minutes,
        PLAN_OPERATION,
        serde_json::to_value(&arguments)?,
    )?;

    if args.json {
        return crate::tty::write_json(&json!({
            "status": "queued",
            "operation": accepted.operation,
            "request_digest": accepted.request_digest,
            "ledger_head": accepted.ledger_head,
            "already_queued": accepted.already_queued,
            "bundles": arguments.bundles,
            "expected_bundle_set": arguments.expected_bundle_set,
        }))
        .map_err(Into::into);
    }
    let mut banner = crate::tty::StatusBanner::new(
        crate::tty::Tone::Good,
        if accepted.already_queued {
            "ALREADY QUEUED"
        } else {
            "QUEUED"
        },
    );
    banner.detail = Some(
        "nothing is installed yet; the node applies the plan's stages in order at its next start and records a receipt: applied, refused, or partially_applied"
            .to_owned(),
    );
    let mut rows: Vec<crate::tty::Row> = arguments
        .bundles
        .iter()
        .enumerate()
        .map(|(position, stage)| {
            crate::tty::Row::key_value(
                format!("stage {}", position + 1),
                format!(
                    "{} {}{}{}",
                    stage.name,
                    stage.staged_digest,
                    if stage.replace { " replace" } else { "" },
                    if stage.allow_rollback {
                        " allow_rollback"
                    } else {
                        ""
                    }
                ),
            )
        })
        .collect();
    rows.push(crate::tty::Row::key_value(
        "request",
        accepted.request_digest.clone(),
    ));
    banner.rows = rows;
    console.status(&banner)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_plan_reads_command_line_is_the_one_this_command_parses() {
        use clap::CommandFactory;
        use ryeos_node::offline_operation::bundle_apply_plan::{
            APPLY_COMMAND, FLAG_DIGEST, FLAG_NAME, FLAG_REPLACE, apply_command,
        };
        let command = ApplyArgs::command();
        assert_eq!(command.get_name(), APPLY_COMMAND.join(" "));
        let flags: Vec<String> = command
            .get_arguments()
            .filter_map(|argument| argument.get_long().map(|long| format!("--{long}")))
            .collect();
        for flag in [FLAG_NAME, FLAG_DIGEST, FLAG_REPLACE] {
            assert!(flags.iter().any(|known| known == flag), "{flag}");
        }
        let digest = "a".repeat(64);
        let words = apply_command("tools", &digest, true);
        let parsed = ApplyArgs::try_parse_from(&words[APPLY_COMMAND.len()..])
            .expect("the plan's command line parses");
        assert_eq!(parsed.name, "tools");
        assert_eq!(parsed.digest, digest);
        assert!(parsed.replace && !parsed.now);
        assert!(
            words
                .iter()
                .all(|word| word != "--now" && word != "--signing-key")
        );
    }

    use super::*;

    #[test]
    fn the_operation_the_sugar_signs_is_in_the_compiled_table() {
        let spec = lookup(OPERATION).unwrap();
        assert!(spec.local_socket_only);
    }

    #[test]
    fn help_names_the_flags() {
        let help = <ApplyArgs as clap::CommandFactory>::command()
            .render_long_help()
            .to_string();
        for flag in ["--name", "--digest", "--replace", "--signing-key", "--json"] {
            assert!(help.contains(flag), "{flag}");
        }
    }

    #[test]
    fn help_names_the_now_flags() {
        let help = <ApplyArgs as clap::CommandFactory>::command()
            .render_long_help()
            .to_string();
        for flag in ["--now", "--wait-secs"] {
            assert!(help.contains(flag), "{flag}");
        }
    }

    #[test]
    fn now_conflicts_with_json_and_wait_secs_needs_now() {
        use clap::Parser;
        let base = ["--name", "docs", "--digest", &"a".repeat(64)];
        let parse =
            |extra: &[&str]| ApplyArgs::try_parse_from(base.iter().chain(extra.iter()).copied());
        assert!(parse(&["--now", "--wait-secs", "30"]).is_ok());
        assert!(parse(&["--now", "--json"]).is_err());
        assert!(parse(&["--wait-secs", "30"]).is_err());
        assert!(parse(&["--now", "--wait-secs", "0"]).is_err());
        assert!(parse(&["--now", "--wait-secs", "601"]).is_err());
    }

    #[test]
    fn a_stop_that_timed_out_says_the_node_was_asked_to_stop_and_other_failures_keep_their_own_text()
     {
        let timed_out = anyhow::anyhow!(
            "{}; try: ryeos stop --force",
            ryeos_node::stop::GRACEFUL_STOP_TIMEOUT
        );
        let text = format!("{:#}", stop_failure(timed_out, 30, "req1"));
        assert!(
            text.contains("asked to stop and had not stopped after 30s"),
            "{text}"
        );
        assert!(text.contains("ryeos status"), "{text}");
        assert!(text.contains("req1 stays queued"), "{text}");
        assert!(!text.contains("left as it was"), "{text}");

        let other = anyhow::anyhow!("stale daemon metadata: gone");
        let text = format!("{:#}", stop_failure(other, 30, "req1"));
        assert!(text.contains("stale daemon metadata: gone"), "{text}");
        assert!(!text.contains("had not stopped"), "{text}");
        assert!(text.contains("req1 stays queued"), "{text}");
    }

    #[test]
    fn a_receipt_with_neither_outcome_nor_code_is_not_reported_applied() {
        let report = json!({
            "receipts": [{ "request_digest": "x", "recorded_at": "t" }],
        });
        match request_outcome(&report, "x") {
            RequestOutcome::Receipt { refused, .. } => assert!(refused),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_request_is_reported_by_its_receipt_its_refusal_or_its_place_in_the_inbox() {
        let report = json!({
            "queued": [{ "request_digest": "q" }],
            "receipts": [
                { "request_digest": "ok", "outcome": "applied", "code": null,
                  "recorded_at": "2026-12-06T00:00:00Z" },
                { "request_digest": "no", "outcome": "refused", "code": "lane_refused",
                  "recorded_at": "2026-12-06T00:01:00Z" },
            ],
            "refusals": [{ "request_digest": "r", "reason": "expired" }],
        });
        assert_eq!(
            request_outcome(&report, "ok"),
            RequestOutcome::Receipt {
                outcome: "applied".into(),
                code: None,
                recorded_at: "2026-12-06T00:00:00Z".into(),
                refused: false,
            }
        );
        assert_eq!(
            request_outcome(&report, "no"),
            RequestOutcome::Receipt {
                outcome: "refused".into(),
                code: Some("lane_refused".into()),
                recorded_at: "2026-12-06T00:01:00Z".into(),
                refused: true,
            }
        );
        assert_eq!(
            request_outcome(&report, "r"),
            RequestOutcome::Refused {
                reason: "expired".into()
            }
        );
        assert_eq!(request_outcome(&report, "q"), RequestOutcome::StillQueued);
        assert_eq!(request_outcome(&report, "x"), RequestOutcome::StillQueued);
    }

    #[test]
    fn the_plan_operation_is_in_the_compiled_table_and_local_only() {
        let spec = lookup(PLAN_OPERATION).unwrap();
        assert!(spec.local_socket_only);
    }

    #[test]
    fn a_stage_is_name_digest_and_record_hash() {
        let digest = "a".repeat(64);
        let record = "b".repeat(64);
        let stage = parse_stage(&format!("site:{digest}:{record}")).unwrap();
        assert_eq!(stage.name, "site");
        assert_eq!(stage.staged_digest, digest);
        assert_eq!(stage.record_hash, record);
        for bad in ["site", "site:x", "site:x:y:z"] {
            assert!(parse_stage(bad).is_err(), "{bad}");
        }
        // A bare stage states both flags false.
        assert!(!stage.replace && !stage.allow_rollback);
    }

    #[test]
    fn a_plan_stage_states_replace_and_allow_rollback_as_named() {
        let digest = "a".repeat(64);
        let record = "b".repeat(64);
        let stages = vec![
            format!("lib:{digest}:{record}"),
            format!("site:{digest}:{record}"),
            format!("docs:{digest}:{record}"),
        ];
        let bundles = plan_stages(
            &stages,
            &["site".to_owned(), "docs".to_owned()],
            &["docs".to_owned()],
        )
        .unwrap();
        let flags: Vec<(&str, bool, bool)> = bundles
            .iter()
            .map(|stage| (stage.name.as_str(), stage.replace, stage.allow_rollback))
            .collect();
        assert_eq!(
            flags,
            [
                ("lib", false, false),
                ("site", true, false),
                ("docs", true, true)
            ]
        );
    }

    #[test]
    fn replace_and_allow_rollback_must_name_a_stage_and_agree() {
        let digest = "a".repeat(64);
        let record = "b".repeat(64);
        let stages = vec![format!("site:{digest}:{record}")];
        let site = || vec!["site".to_owned()];
        let other = || vec!["other".to_owned()];
        let refused = [
            plan_stages(&stages, &other(), &[]),
            plan_stages(&stages, &site(), &other()),
            plan_stages(&stages, &[], &site()),
            plan_stages(&stages, &["site".to_owned(), "site".to_owned()], &[]),
        ];
        for result in refused {
            assert!(result.is_err());
        }
        let error = plan_stages(&stages, &[], &site()).unwrap_err();
        assert!(
            format!("{error:#}").contains("needs `--replace site`"),
            "{error:#}"
        );
    }
}
