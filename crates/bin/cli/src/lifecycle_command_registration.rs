//! `ryeos command-registration {grant,revoke}` on a stopped node.
//!
//! On a running node these verbs are service commands and this module hands
//! them back unhandled. On a stopped node they apply the signed offline
//! operations `node.command-registration.grant` and
//! `node.command-registration.revoke`, which write the grant record or its
//! tombstone directly; the node loads it at its next start.
//!
//! Caps are always the operator's explicit `--cap` flags. `--from-request`
//! shows what the bundle's request document asks for, and the publisher the
//! node recorded for it, as data; it never fills the caps in and never grants.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::Parser;
use serde_json::json;

use crate::lifecycle_commands::parse_or_render_help;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos command-registration grant",
    about = "Grant command-registration caps to an installed bundle",
    long_about = "Gives one installed bundle the named command-registration caps, bound to the publisher the node recorded when it registered the bundle. Every cap must be named with --cap and must be one the node's command-registration policy requires (see `ryeos command-registration policy` on a running node). A bundle must be in the node's startup bundle set: a bundle pulled while the node runs activates at the next start, and a grant for it is refused with command_registration_grant_bundle_not_active until then. A native or seed bundle has no recorded publisher and is refused; its caps come from the policy set at init. --from-request only shows what the bundle's request document asks for and the publisher the node recorded; it grants nothing. On a stopped node the grant is written now and loaded at the next start; on a running node the registry is swapped without a restart.",
    no_binary_name = true
)]
struct GrantArgs {
    /// The installed bundle's name.
    bundle: String,

    /// A cap to grant (repeatable). Required to grant; never inferred.
    #[arg(long = "cap", action = clap::ArgAction::Append)]
    caps: Vec<String>,

    /// Show the bundle's request document and recorded publisher as data,
    /// then stop. Nothing is granted.
    #[arg(long)]
    from_request: bool,

    /// Record the digest of the bundle's request document on the grant, as
    /// evidence of what was shown. The document's caps are not used.
    #[arg(long)]
    request_document: bool,

    #[arg(long)]
    app_root: Option<PathBuf>,

    #[arg(long)]
    json: bool,
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos command-registration revoke",
    about = "Withdraw a command-registration grant",
    long_about = "Writes a node-signed tombstone for the grant. On a stopped node the change is loaded at the next start; on a running node the registry is rebuilt and swapped, and commands already running keep the registry they started under.",
    no_binary_name = true
)]
struct RevokeArgs {
    /// The grant's id, as `ryeos command-registration list` shows it.
    grant_id: String,

    #[arg(long)]
    reason: String,

    #[arg(long)]
    app_root: Option<PathBuf>,

    #[arg(long)]
    json: bool,
}

fn app_root(explicit: Option<PathBuf>) -> Result<PathBuf> {
    Ok(ryeos_node::NodeConfig::load_local(explicit)?.app_root)
}

/// The bundle's root as the node registered and verified it: the same path
/// the node-config loader reads, never a path guessed from the bundle's name.
fn verified_bundle_root(app_root: &std::path::Path, bundle: &str) -> Result<PathBuf> {
    let inputs = ryeos_node::offline_operation::host::load_command_registration_inputs(app_root)?;
    match inputs
        .bundles
        .into_iter()
        .find(|record| record.name == bundle)
    {
        Some(record) => Ok(record.path),
        None => bail!(
            "command_registration_grant_bundle_not_active: bundle `{bundle}` is not in the \
             node's startup bundle set; a pulled bundle activates at the next start"
        ),
    }
}

/// The `command_registration` doctor row: the grants in force, the void
/// grants, and the commands the node leaves out because their grant was
/// revoked or is void. It reads the signed grants and the installed bundles
/// from disk, and runs the same node-config load a start runs to find the
/// exclusions.
pub(crate) fn doctor_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{CheckResult, FAIL, OK, WARN};
    let row = |status: &str, detail: serde_json::Value| CheckResult {
        name: "command_registration".to_owned(),
        status: status.to_owned(),
        detail,
    };
    match doctor_detail(app_root) {
        Ok((detail, attention)) => row(if attention { WARN } else { OK }, detail),
        Err(error) => row(FAIL, json!({ "error": format!("{error:#}") })),
    }
}

fn doctor_detail(app_root: &std::path::Path) -> Result<(serde_json::Value, bool)> {
    let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)
        .map_err(|error| anyhow::anyhow!("load the node's public key: {error}"))?;
    let history = ryeos_app::command_registration_grant::load_grant_history(app_root, &node_key)?;
    let inputs = ryeos_node::offline_operation::host::load_command_registration_inputs(app_root)?;
    let described = ryeos_app::command_registration_grant::describe_grants(
        &inputs.policy,
        &history.live,
        &inputs.bundles,
    )?;
    let live: Vec<_> = described.iter().filter(|view| !view.void).collect();
    let void: Vec<_> = described.iter().filter(|view| view.void).collect();

    // The exclusions come from the real load; when it cannot run here the row
    // still lists the grants and says so.
    let trust_store = ryeos_engine::trust::TrustStore::load_node_registry(app_root)?;
    let loaded = ryeos_app::node_config::loader::NodeConfigLoader {
        app_root,
        trust_store: &trust_store,
    }
    .load_full_reporting(
        &ryeos_app::node_config::NodeConfigTable::new(),
        &inputs.bundles,
        &inputs.policy,
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        &history,
    );
    let (excluded, exclusion_note) = match loaded {
        Ok((_, excluded)) => (excluded, None),
        Err(error) => (
            Vec::new(),
            Some(format!(
                "exclusions could not be computed offline: {error:#}"
            )),
        ),
    };
    let attention = !void.is_empty() || !excluded.is_empty() || exclusion_note.is_some();
    Ok((
        json!({
            "live_grants": live,
            "void_grants": void,
            "revoked_grant_ids": history.revoked.iter().map(|(id, _)| id).collect::<Vec<_>>(),
            "excluded_commands": excluded,
            "exclusion_note": exclusion_note,
        }),
        attention,
    ))
}

fn node_is_running(app_root: &std::path::Path) -> bool {
    ryeos_node::trust_registry::refuse_while_running(app_root).is_err()
}

/// Handle `verb` when the node is stopped. Returns false, leaving the verb to
/// the service command, when the node is running.
pub fn run(verb: &str, argv: &[String], console: &crate::tty::Console) -> Result<bool> {
    match verb {
        "grant" => run_grant(argv, console),
        "revoke" => run_revoke(argv, console),
        other => bail!("unknown command-registration verb `{other}`"),
    }
}

fn run_grant(argv: &[String], console: &crate::tty::Console) -> Result<bool> {
    let Some(args) = parse_or_render_help::<GrantArgs>(argv, console)? else {
        return Ok(true);
    };
    let app_root = app_root(args.app_root.clone())?;
    if args.from_request {
        show_request(&app_root, &args, console)?;
        return Ok(true);
    }
    if node_is_running(&app_root) {
        return Ok(false);
    }
    let request_document_digest = if args.request_document {
        let root = verified_bundle_root(&app_root, &args.bundle)?;
        match ryeos_app::command_registration_request::read_request_document(&root, &args.bundle)? {
            Some(found) => Some(found.digest),
            None => bail!(
                "command_registration_request_document_missing: bundle `{}` carries no {}",
                args.bundle,
                ryeos_app::command_registration_request::REQUEST_DOCUMENT_PATH
            ),
        }
    } else {
        None
    };
    let arguments = ryeos_node::offline_operation::handlers::CommandRegistrationGrantArguments {
        bundle: args.bundle.clone(),
        caps: args.caps.clone(),
        request_document_digest,
    };
    arguments.validate()?;
    apply(
        "node.command-registration.grant",
        serde_json::to_value(arguments)?,
        &app_root,
        args.json,
        console,
    )?;
    Ok(true)
}

fn run_revoke(argv: &[String], console: &crate::tty::Console) -> Result<bool> {
    let Some(args) = parse_or_render_help::<RevokeArgs>(argv, console)? else {
        return Ok(true);
    };
    let app_root = app_root(args.app_root.clone())?;
    if node_is_running(&app_root) {
        return Ok(false);
    }
    let arguments = ryeos_node::offline_operation::handlers::CommandRegistrationRevokeArguments {
        grant_id: args.grant_id.clone(),
        reason: args.reason.clone(),
    };
    arguments.validate()?;
    apply(
        "node.command-registration.revoke",
        serde_json::to_value(arguments)?,
        &app_root,
        args.json,
        console,
    )?;
    Ok(true)
}

/// Print the request document and the recorded publisher as data.
fn show_request(
    app_root: &std::path::Path,
    args: &GrantArgs,
    console: &crate::tty::Console,
) -> Result<()> {
    let root = verified_bundle_root(app_root, &args.bundle)?;
    let found =
        ryeos_app::command_registration_request::read_request_document(&root, &args.bundle)?;
    // The publisher the node recorded, when the node's registrations can be
    // read; a native bundle has none.
    let publisher = ryeos_node::offline_operation::host::load_command_registration_inputs(app_root)
        .ok()
        .and_then(|inputs| {
            inputs
                .bundles
                .into_iter()
                .find(|record| record.name == args.bundle)
        })
        .and_then(|record| record.lane)
        .map(|lane| format!("fp:{}", lane.publisher_fingerprint));
    let shown = json!({
        "bundle": args.bundle,
        "recorded_publisher": publisher,
        "request_document": found.as_ref().map(|found| &found.document),
        "request_document_digest": found.as_ref().map(|found| &found.digest),
        "note": "shown as data only; nothing is granted. Grant with explicit --cap flags.",
    });
    if args.json {
        return crate::tty::write_json(&shown).map_err(Into::into);
    }
    console.text(&format!("{}\n", serde_json::to_string_pretty(&shown)?))?;
    Ok(())
}

fn apply(
    operation: &str,
    arguments: serde_json::Value,
    app_root: &std::path::Path,
    json: bool,
    console: &crate::tty::Console,
) -> Result<()> {
    let applied = crate::offline_apply::CliHost::new().apply(
        app_root,
        operation,
        arguments,
        BTreeMap::new(),
        BTreeMap::new(),
    )?;
    if json {
        return crate::tty::write_json(
            &json!({ "status": "applied", "operation": operation, "result": applied.result }),
        )
        .map_err(Into::into);
    }
    console.text(&format!(
        "{operation} applied: {}\n",
        serde_json::to_string_pretty(&applied.result)?
    ))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_takes_each_cap_from_a_flag() {
        let args = GrantArgs::try_parse_from(["tools", "--cap", "a", "--cap", "b"]).unwrap();
        assert_eq!(args.caps, vec!["a".to_owned(), "b".to_owned()]);
        assert!(!args.from_request);
    }

    #[test]
    fn from_request_does_not_supply_caps() {
        let args = GrantArgs::try_parse_from(["tools", "--from-request"]).unwrap();
        assert!(args.from_request && args.caps.is_empty());
    }

    #[test]
    fn revoke_requires_a_reason() {
        assert!(RevokeArgs::try_parse_from(["abc"]).is_err());
    }
}
