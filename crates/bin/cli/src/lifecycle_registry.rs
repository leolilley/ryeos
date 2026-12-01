//! `ryeos registry add` and `ryeos registry remove`: the request builders for
//! the signed offline operations that pin and unpin a registry.
//!
//! Each command signs its request with the node's operator key and queues it
//! in the node's inbox; it changes nothing now. The daemon applies it at its
//! next start, and the receipt is read with `ryeos node offline-operation
//! list`. A key holding a delegated grant signs the same operation with
//! `ryeos node offline-operation sign`, where the node's profile delegates it.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Parser;
use ryeos_node::offline_operation::deliver::{DeliveryError, accept_local, local_facts_report};
use ryeos_node::offline_operation::facts::MANDATORY_FACTS;
use ryeos_node::offline_operation::handlers::{RegistryPinArguments, RegistryUnpinArguments};
use ryeos_node::offline_operation::sign::{SignDraft, sign_request_now};
use ryeos_node::offline_operation::table::lookup;
use serde_json::{Value, json};

use crate::lifecycle_commands::parse_or_render_help;

const PIN: &str = "node.registry.pin";
const UNPIN: &str = "node.registry.unpin";

/// The flags both commands share.
#[derive(clap::Args, Debug)]
struct Signing {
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

#[derive(Parser, Debug)]
#[command(
    name = "ryeos registry add",
    about = "Queue the signed request that pins a registry at the node's next start",
    long_about = "Signs a `node.registry.pin` request with this node's operator key and queues it. Nothing changes now. At its next start the node writes a node-signed pin record for the registry: its base URL and the fingerprint of the node key that signs its published index. `ryeos pull <bundle>@<version> --from <name>` then resolves names through that index. A pin grants nothing: the publisher pin and the node key still bind every pulled byte. Adding a name that is already pinned replaces its record.",
    no_binary_name = true
)]
struct AddArgs {
    /// The registry's name on this node: 1 to 64 letters, digits, '-', '_' or
    /// '.', not starting with '.'.
    name: String,

    /// The registry node's base URL: https, scheme and host only.
    url: String,

    /// The registry node's key fingerprint, `fp:<64 hex>`.
    #[arg(long)]
    node: String,

    #[command(flatten)]
    signing: Signing,
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos registry remove",
    about = "Queue the signed request that unpins a registry at the node's next start",
    long_about = "Signs a `node.registry.unpin` request with this node's operator key and queues it. Nothing changes now. At its next start the node removes the registry's pin record; removing a name that is not pinned converges. The index high-water the node kept for the registry stays, so pinning the same name again never accepts an older index.",
    no_binary_name = true
)]
struct RemoveArgs {
    /// The pinned registry's name.
    name: String,

    #[command(flatten)]
    signing: Signing,
}

pub fn run(verb: &str, argv: &[String], console: &crate::tty::Console) -> Result<()> {
    match verb {
        "add" => {
            let Some(args) = parse_or_render_help::<AddArgs>(argv, console)? else {
                return Ok(());
            };
            let arguments = RegistryPinArguments {
                name: args.name.clone(),
                url: args.url.clone(),
                node_fingerprint: args.node.clone(),
            };
            arguments.validate()?;
            queue(
                &args.signing,
                PIN,
                serde_json::to_value(&arguments)?,
                console,
            )
        }
        "remove" => {
            let Some(args) = parse_or_render_help::<RemoveArgs>(argv, console)? else {
                return Ok(());
            };
            let arguments = RegistryUnpinArguments {
                name: args.name.clone(),
            };
            arguments.validate()?;
            queue(
                &args.signing,
                UNPIN,
                serde_json::to_value(&arguments)?,
                console,
            )
        }
        other => bail!("unknown registry verb `{other}`"),
    }
}

/// Sign `operation` with `arguments` against the node's current facts and
/// queue it in the node's inbox.
fn queue(
    signing: &Signing,
    operation: &str,
    arguments: Value,
    console: &crate::tty::Console,
) -> Result<()> {
    let app_root = ryeos_node::NodeConfig::load_local(signing.app_root.clone())?.app_root;
    let accepted = queue_request(
        &app_root,
        signing.signing_key.clone(),
        signing.lifetime_minutes,
        operation,
        arguments.clone(),
        BTreeMap::new(),
    )?;
    report_queued(console, signing.json, &accepted, &arguments)
}

/// Sign `operation` with the node's own operator key against the node's
/// current facts and queue it, with its inputs, in the inbox of the node on
/// this machine, running or not. The node applies it at its next start.
pub(crate) fn queue_request(
    app_root: &std::path::Path,
    signing_key: Option<PathBuf>,
    lifetime_minutes: Option<u32>,
    operation: &str,
    arguments: Value,
    inputs: BTreeMap<String, Vec<u8>>,
) -> Result<ryeos_node::offline_operation::deliver::Accepted> {
    let key_path = crate::lifecycle_offline_operation::operator_key_path(
        Some(app_root.to_path_buf()),
        signing_key,
    )?;
    let key = lillux::crypto::load_signing_key(&key_path)
        .with_context(|| format!("load the signing key {}", key_path.display()))?;
    let signer = lillux::signature::compute_fingerprint(&key.verifying_key());

    let report = local_facts_report(app_root, Some(&signer))?;
    if report.pointer("/signer/local_operator") != Some(&Value::Bool(true)) {
        bail!(
            "{signer} is not this node's own operator key; a delegated key signs {operation} with `ryeos node offline-operation sign`"
        );
    }
    let (node_fingerprint, pins) = request_pins(&report, operation)?;
    let delivery = sign_request_now(
        SignDraft {
            node_fingerprint,
            operation: operation.to_owned(),
            arguments,
            inputs,
            expected_result: BTreeMap::new(),
            pins,
            lifetime_minutes,
            remote: None,
        },
        &key,
    )?;
    accept_local(app_root, &delivery.request, &delivery.input_bytes()?).map_err(|error| match error
    {
        DeliveryError::Refused(refusal) => {
            anyhow::anyhow!("the node refused the request: {refusal}")
        }
        DeliveryError::Failed(error) => error.context("queue the request"),
    })
}

/// The node fingerprint and the fact pins the operation's request carries:
/// every mandatory fact and the operation's own preconditions, read from the
/// node's facts report.
fn request_pins(report: &Value, operation: &str) -> Result<(String, BTreeMap<String, String>)> {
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
    Ok((node_fingerprint, pins))
}

fn report_queued(
    console: &crate::tty::Console,
    json: bool,
    accepted: &ryeos_node::offline_operation::deliver::Accepted,
    arguments: &Value,
) -> Result<()> {
    if json {
        return crate::tty::write_json(&json!({
            "status": "queued",
            "operation": accepted.operation,
            "request_digest": accepted.request_digest,
            "ledger_head": accepted.ledger_head,
            "already_queued": accepted.already_queued,
            "arguments": arguments,
        }))
        .map_err(Into::into);
    }
    let mut banner = crate::tty::StatusBanner::new(
        crate::tty::Tone::Success,
        if accepted.already_queued {
            "ALREADY QUEUED"
        } else {
            "QUEUED"
        },
    );
    banner.detail = Some(
        "nothing changes yet; the node applies the request at its next start and records a receipt, applied or refused"
            .to_owned(),
    );
    let mut rows = vec![crate::tty::Row::key_value(
        "operation",
        accepted.operation.clone(),
    )];
    for field in ["name", "url", "node_fingerprint"] {
        if let Some(value) = arguments.get(field).and_then(Value::as_str) {
            rows.push(crate::tty::Row::key_value(field, value.to_owned()));
        }
    }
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
    fn the_operations_the_commands_sign_are_in_the_compiled_table() {
        for operation in [PIN, UNPIN] {
            let spec = lookup(operation).unwrap();
            assert!(spec.authority_bearing, "{operation}");
        }
    }

    #[test]
    fn the_request_pins_every_mandatory_fact_and_the_registries_fact() {
        let mut facts = serde_json::Map::new();
        for fact in MANDATORY_FACTS
            .iter()
            .chain(lookup(PIN).unwrap().preconditions)
        {
            facts.insert((*fact).to_owned(), json!(format!("v-{fact}")));
        }
        let report = json!({ "node_fingerprint": "ab", "facts": facts });
        let (node, pins) = request_pins(&report, PIN).unwrap();
        assert_eq!(node, "ab");
        assert_eq!(
            pins.get(ryeos_node::offline_operation::facts::FACT_REGISTRIES),
            Some(&"v-registries".to_owned())
        );
        assert_eq!(pins.len(), facts.len());

        let mut short = report.clone();
        short["facts"]
            .as_object_mut()
            .unwrap()
            .remove(ryeos_node::offline_operation::facts::FACT_REGISTRIES);
        let error = request_pins(&short, PIN).unwrap_err();
        assert!(error.to_string().contains("registries"), "{error}");
    }

    #[test]
    fn help_names_the_arguments_and_flags() {
        let add = <AddArgs as clap::CommandFactory>::command()
            .render_long_help()
            .to_string();
        for flag in ["<NAME>", "<URL>", "--node", "--signing-key", "--json"] {
            assert!(add.contains(flag), "{flag}");
        }
        let remove = <RemoveArgs as clap::CommandFactory>::command()
            .render_long_help()
            .to_string();
        assert!(remove.contains("<NAME>"));
    }

    #[test]
    fn a_traversal_name_or_bad_fingerprint_is_refused_before_signing() {
        let args =
            AddArgs::try_parse_from(["../x", "https://r.example", "--node", "fp:ab"]).unwrap();
        let arguments = RegistryPinArguments {
            name: args.name,
            url: args.url,
            node_fingerprint: args.node,
        };
        assert!(arguments.validate().is_err());
        let bad_fp = RegistryPinArguments {
            name: "pull-pub".to_owned(),
            url: "https://r.example".to_owned(),
            node_fingerprint: "fp:ab".to_owned(),
        };
        assert!(bad_fp.validate().is_err());
    }
}
