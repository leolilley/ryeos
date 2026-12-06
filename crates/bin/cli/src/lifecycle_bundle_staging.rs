//! `ryeos node bundle-staging apply` and `apply-plan`: the request builders
//! for the signed offline operations that activate one staged bundle, or the
//! stages of a pull's plan in order.
//!
//! The command signs the request with the node's own operator key and queues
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
use ryeos_node::offline_operation::sign::{SignDraft, sign_request_now_via};
use ryeos_node::offline_operation::table::lookup;
use serde_json::{Value, json};

use crate::lifecycle_commands::parse_or_render_help;

const OPERATION: &str = "node.bundle.apply-staged";
const PLAN_OPERATION: &str = "node.bundle.apply-staged-plan";

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node bundle-staging apply",
    about = "Queue the signed request that activates a staged bundle at the node's next start",
    long_about = "Signs a `node.bundle.apply-staged` request with this node's operator key and queues it. Nothing is applied now. At its next start the node reads the stage, verifies its node-signed record and evidence, copies the tree into its own install staging directory, recomputes the tree digest on that copy, verifies the bundle's signers against its trust store as it stands then, installs it by the same path as `bundle install`, checks the digest again after the tree is in place, and removes the stage. The request pins the bundle set that results, so a bundle installed or removed in between refuses it. A refusal is a receipt with a closed code (see `ryeos node offline-operation list`), the stage stays and shows as apply_refused to the operator, and the node boots without the bundle. Only the node's own operator key can sign this operation. A stage that will not be applied is removed while the node runs with `ryeos bundle stage-clear`.",
    no_binary_name = true
)]
struct ApplyArgs {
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

    /// How long the request stays valid, in minutes. Defaults to 60; at most
    /// 1440.
    #[arg(long)]
    lifetime_minutes: Option<u32>,

    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

pub fn run_apply(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<ApplyArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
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
    Ok(())
}

/// Sign `arguments` for `operation` with the node's own operator key and
/// queue the request in the node's inbox.
fn sign_and_queue(
    app_root: &Path,
    signing_key: Option<PathBuf>,
    lifetime_minutes: Option<u32>,
    operation: &str,
    arguments: Value,
) -> Result<Accepted> {
    let key_path = crate::lifecycle_offline_operation::operator_key_path(
        Some(app_root.to_path_buf()),
        signing_key,
    )?;
    let person = crate::person_key::resolve(&key_path)
        .with_context(|| format!("load the signing key {}", key_path.display()))?;
    let signer = person.fingerprint().to_owned();

    let report = local_facts_report(app_root, Some(&signer))?;
    if report.pointer("/signer/local_operator") != Some(&Value::Bool(true)) {
        bail!(
            "{signer} is not this node's own operator key; only the local operator may sign {operation}"
        );
    }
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
    let delivery = sign_request_now_via(
        SignDraft {
            node_fingerprint,
            operation: operation.to_owned(),
            arguments,
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            pins,
            lifetime_minutes,
            remote: None,
        },
        &signer,
        |domain, payload| {
            person
                .sign_in_domain(domain, payload)
                .map_err(anyhow::Error::from)
        },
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
    no_binary_name = true
)]
struct ApplyPlanArgs {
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

    /// How long the request stays valid, in minutes. Defaults to 60; at most
    /// 1440.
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
    use super::*;

    #[test]
    fn the_operation_the_sugar_signs_is_in_the_compiled_table() {
        let spec = lookup(OPERATION).unwrap();
        assert!(spec.local_signer_only);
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
    fn the_plan_operation_is_in_the_compiled_table_and_local_only() {
        let spec = lookup(PLAN_OPERATION).unwrap();
        assert!(spec.local_signer_only);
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
