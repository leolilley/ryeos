//! `ryeos node offline-operation {sign,submit,list}`: the operator's side of
//! signed offline operations delivered to a node that is not the machine the
//! operator sits at.
//!
//! `sign` builds and signs a request, offline, against facts read from the
//! node. `submit` sends a signed request to a running node's route, which
//! queues it for the next startup; the node stops for it only when the
//! operator says `--stop`. `list` reads what a node has queued, applied and
//! refused. The node decides everything: nothing here is applied by the
//! command line, and what `sign` checks the node checks again.
//!
//! With `--remote <name>` the call goes to the operator's own node instead,
//! which forwards it to that remote under the delegation the operator stored
//! for it (`ryeos remote delegate`). The remote admits the operator as the
//! principal; the operator's key signs the request and the call to its own
//! node, and never leaves this process.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use ryeos_node::offline_operation::facts::MANDATORY_FACTS;
use ryeos_node::offline_operation::sign::{Delivery, RemoteSigner, SignDraft, sign_request_now};
use ryeos_node::offline_operation::table::lookup;
use serde_json::{Value, json};

/// Largest document the command reads: a delivery carries a request and every
/// input the table allows, base64 encoded.
const MAX_DOCUMENT_BYTES: u64 = 4 * 1024 * 1024;

fn read_bytes(path: &Path, what: &str) -> Result<Vec<u8>> {
    lillux::read_regular_file_bounded_no_follow(path, MAX_DOCUMENT_BYTES)
        .with_context(|| format!("read {what} {}", path.display()))
}

fn read_json(path: &Path, what: &str) -> Result<Value> {
    serde_json::from_slice(&read_bytes(path, what)?)
        .with_context(|| format!("parse {what} {}", path.display()))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    ensure!(
        lillux::inspect_optional_entry_no_follow(path)?.is_none(),
        "{} already exists; it is not overwritten",
        path.display()
    );
    lillux::atomic_write_private(path, bytes).with_context(|| format!("write {}", path.display()))
}

pub(crate) fn operator_key_path(
    app_root: Option<PathBuf>,
    signing_key: Option<PathBuf>,
) -> Result<PathBuf> {
    match signing_key {
        Some(path) => Ok(path),
        None => Ok(crate::transport::signing::client_signing_key_path(
            &ryeos_node::NodeConfig::load_local(app_root)?.app_root,
        )?),
    }
}

// ── sign ─────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node offline-operation sign",
    about = "Sign an offline-operation request against a node's facts, without the node",
    long_about = "Builds and signs one request. The facts it is signed against come from the node: a file holding the output of `ryeos node offline-operation facts --json` (local, or of a remote with --remote), or the volume of a node on this machine. The facts name the authority the signing key holds on that node, read for that key: the node's local operator signs without a grant, and a remote operator's request names its current grant digest and origin site from them. Facts read for another key, or for a key the node holds no grant for, are refused. The request is valid for the node's recorded default lifetime unless --lifetime-minutes says otherwise, up to the node's recorded maximum. The output is a delivery document for `submit`; --stage-dir also writes the files a platform delivers to a node that cannot start.",
    no_binary_name = true
)]
struct SignArgs {
    /// The operation id, for example `node.policy-apply`.
    #[arg(long)]
    operation: String,

    /// JSON file with the operation's arguments object. Defaults to `{}`.
    #[arg(long)]
    arguments: Option<PathBuf>,

    /// An input file for one of the operation's slots, as `slot=path`.
    #[arg(long = "input")]
    inputs: Vec<String>,

    /// A result fact the request pins, as `fact=sha256`.
    #[arg(long = "expect")]
    expected: Vec<String>,

    /// JSON file with the node's facts, as printed by `facts --json` for the
    /// signing key.
    #[arg(long, conflicts_with = "from_node")]
    facts: Option<PathBuf>,

    /// App root of a node on this machine to read the facts from.
    #[arg(long)]
    from_node: Option<PathBuf>,

    /// The node's fingerprint, when the facts file does not carry it.
    #[arg(long)]
    node: Option<String>,

    /// The signing key (PKCS#8 PEM). Defaults to the operator key under the
    /// app root.
    #[arg(long)]
    signing_key: Option<PathBuf>,

    /// App root holding the default operator key.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// How long the request stays valid, in minutes. Defaults to the node's
    /// recorded default; at most its recorded maximum.
    #[arg(long)]
    lifetime_minutes: Option<u32>,

    /// Write the delivery document here instead of printing it.
    #[arg(long)]
    out: Option<PathBuf>,

    /// Also write `request.json` and `inputs/<digest>` here, the files a
    /// platform delivers to a node that cannot start.
    #[arg(long)]
    stage_dir: Option<PathBuf>,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

fn split_pair<'a>(value: &'a str, what: &str) -> Result<(&'a str, &'a str)> {
    value
        .split_once('=')
        .filter(|(left, right)| !left.is_empty() && !right.is_empty())
        .with_context(|| format!("{what} `{value}` is not `name=value`"))
}

pub fn run_sign(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = crate::lifecycle_commands::parse_or_render_help::<SignArgs>(argv, console)?
    else {
        return Ok(());
    };
    let spec = lookup(&args.operation)
        .with_context(|| format!("this build has no offline operation `{}`", args.operation))?;
    let key_path = operator_key_path(args.app_root, args.signing_key)?;
    let key = lillux::crypto::load_signing_key(&key_path)
        .with_context(|| format!("load the signing key {}", key_path.display()))?;
    let signer_fingerprint = lillux::signature::compute_fingerprint(&key.public_key());
    let report = match (&args.facts, &args.from_node) {
        (Some(path), None) => read_json(path, "facts")?,
        (None, Some(app_root)) => {
            let app_root = ryeos_node::NodeConfig::load_local(Some(app_root.clone()))?.app_root;
            ryeos_node::offline_operation::deliver::local_facts_report(
                &app_root,
                Some(&signer_fingerprint),
            )?
        }
        _ => bail!("give exactly one of --facts and --from-node"),
    };
    let remote = signer_authority(&report, &signer_fingerprint)?;
    let facts = report
        .get("facts")
        .and_then(Value::as_object)
        .context("the facts document has no `facts` object")?;
    let mut pins = BTreeMap::new();
    for fact in MANDATORY_FACTS.iter().chain(spec.preconditions) {
        let value = facts
            .get(*fact)
            .and_then(Value::as_str)
            .with_context(|| format!("the facts document does not report `{fact}`"))?;
        pins.insert((*fact).to_owned(), value.to_owned());
    }
    let node_fingerprint = match (&args.node, report.get("node_fingerprint")) {
        (Some(node), _) => node.clone(),
        (None, Some(Value::String(node))) => node.clone(),
        _ => bail!("the facts document does not name the node; give --node"),
    };
    let mut inputs = BTreeMap::new();
    for pair in &args.inputs {
        let (slot, path) = split_pair(pair, "--input")?;
        ensure!(
            inputs
                .insert(slot.to_owned(), read_bytes(Path::new(path), "input")?)
                .is_none(),
            "input slot `{slot}` is given twice"
        );
    }
    let mut expected_result = BTreeMap::new();
    for pair in &args.expected {
        let (fact, digest) = split_pair(pair, "--expect")?;
        expected_result.insert(fact.to_owned(), digest.to_owned());
    }
    let arguments = match &args.arguments {
        Some(path) => read_json(path, "arguments")?,
        None => json!({}),
    };
    let delivery = sign_request_now(
        SignDraft {
            node_fingerprint,
            operation: args.operation,
            arguments,
            inputs,
            expected_result,
            pins,
            limits: ryeos_node::offline_operation::limits::from_report(&report)?,
            lifetime_minutes: args.lifetime_minutes,
            remote,
        },
        &key,
    )?;
    let request_digest = delivery.request.digest()?;
    let text = serde_json::to_vec_pretty(&delivery)?;
    if let Some(directory) = &args.stage_dir {
        stage(directory, &delivery)?;
    }
    if let Some(path) = &args.out {
        write_new(path, &text)?;
    }
    if args.json || (args.out.is_none() && args.stage_dir.is_none()) {
        // The delivery itself is the machine output.
        crate::tty::write_json(&delivery)?;
        return Ok(());
    }
    let mut banner = crate::tty::StatusBanner::new(crate::tty::Tone::Good, "REQUEST SIGNED");
    banner.detail = Some(format!(
        "{} for node {}",
        delivery.request.body.operation, delivery.request.body.node_fingerprint
    ));
    banner.rows = vec![
        crate::tty::Row::key_value("request", request_digest),
        crate::tty::Row::key_value("signer", delivery.request.body.signer_fingerprint.clone()),
        crate::tty::Row::key_value("not after", delivery.request.body.not_after.clone()),
    ];
    if let Some(path) = &args.out {
        banner.rows.push(crate::tty::Row::key_value(
            "delivery",
            path.display().to_string(),
        ));
    }
    if let Some(directory) = &args.stage_dir {
        banner.rows.push(crate::tty::Row::key_value(
            "staged",
            directory.display().to_string(),
        ));
    }
    console.status(&banner)?;
    Ok(())
}

/// Facts that name no signer: read before signers were reported, or taken
/// from a startup log.
pub const FACTS_WITHOUT_SIGNER: &str = "offline_operation_facts_without_signer";
/// Facts read for another key than the one signing.
pub const FACTS_FOR_ANOTHER_SIGNER: &str = "offline_operation_facts_for_another_signer";
/// The node holds no usable grant for the signing key.
pub const SIGNER_UNGRANTED: &str = "offline_operation_signer_ungranted";

/// The authority the signing key holds on the node, from the facts read for
/// it: `None` for the node's local operator, who names no grant, or the grant
/// digest and origin site a remote operator's request names. Every other case
/// is refused with its code and cure; nothing is assumed.
fn signer_authority(report: &Value, fingerprint: &str) -> Result<Option<RemoteSigner>> {
    let read_again = "read them again for this key: `ryeos node offline-operation facts --json \
                      [--signing-key <key>]` on the node's machine, or `ryeos node \
                      offline-operation facts --remote <name> --json` through your own node";
    let Some(signer) = report.get("signer").filter(|value| value.is_object()) else {
        bail!(
            "{FACTS_WITHOUT_SIGNER}: the facts do not say what authority the signing key holds on the node; {read_again}"
        );
    };
    let text = |field: &str| signer.get(field).and_then(Value::as_str);
    if text("fingerprint") != Some(fingerprint) {
        bail!(
            "{FACTS_FOR_ANOTHER_SIGNER}: the facts were read for {}, but the signing key is {fingerprint}; {read_again}",
            text("fingerprint").unwrap_or("no key")
        );
    }
    if signer.get("local_operator") == Some(&Value::Bool(true)) {
        return Ok(None);
    }
    let Some(grant_digest) = text("grant_digest") else {
        // The free-text reason reaches only the operator; any other reader
        // gets the closed code.
        let reason = text("grant_error")
            .or_else(|| text("grant_error_code"))
            .map(|error| format!(" ({error})"))
            .unwrap_or_default();
        bail!(
            "{SIGNER_UNGRANTED}: the node holds no usable grant for {fingerprint}{reason}; its local operator grants it a remote_principal grant bound to your origin site with the exact `ryeos.offline.<operation>` scope"
        );
    };
    let Some(origin_site_id) = text("origin_site_id") else {
        bail!(
            "{SIGNER_UNGRANTED}: the node's grant for {fingerprint} is a `{}` grant bound to no origin site; only a remote_principal grant may sign offline operations from outside the node",
            text("principal_class").unwrap_or("unknown")
        );
    };
    Ok(Some(RemoteSigner {
        grant_digest: grant_digest.to_owned(),
        origin_site_id: origin_site_id.to_owned(),
    }))
}

/// Write the request and its inputs as a platform delivers them to a node
/// that cannot start: `request.json`, and `inputs/<digest>` for each input.
fn stage(directory: &Path, delivery: &Delivery) -> Result<()> {
    let inputs = directory.join("inputs");
    std::fs::create_dir_all(&inputs).with_context(|| format!("create {}", inputs.display()))?;
    for (digest, bytes) in delivery.input_bytes()? {
        write_new(&inputs.join(digest), &bytes)?;
    }
    write_new(
        &directory.join("request.json"),
        &delivery.request.to_bytes()?,
    )
}

// ── remote calls ─────────────────────────────────────────────────────

/// One signed call to a node's offline-operation route. `url` names the node;
/// absent, the daemon of the local app root.
async fn call(
    url: Option<&str>,
    app_root: Option<PathBuf>,
    signing_key: Option<PathBuf>,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value> {
    let config_root = ryeos_node::NodeConfig::load_local(app_root.clone())
        .ok()
        .map(|config| config.app_root);
    let base = match url {
        Some(url) => url.to_owned(),
        None => {
            let root = config_root
                .as_deref()
                .context("no --url given and no local node to reach")?;
            crate::transport::http::resolve_daemon_url(root).await?
        }
    };
    let key_path = match (signing_key, config_root.as_deref()) {
        (Some(path), _) => path,
        (None, Some(root)) => crate::transport::signing::client_signing_key_path(root)?,
        (None, None) => bail!("no --signing-key given and no local operator key to use"),
    };
    let signer = crate::transport::signing::Signer::load(&key_path)?;
    let discovered = crate::transport::discovery::discover_audience(&base).await?;
    let bytes = match body {
        Some(body) => serde_json::to_vec(body)?,
        None => Vec::new(),
    };
    let headers = signer.sign(method, path, &bytes, &discovered.principal_id)?;
    let target = format!("{}{path}", discovered.base_url.trim_end_matches('/'));
    let reply = match (method, url, config_root.as_deref()) {
        // A delivery to the node on this machine goes over its operator
        // socket: an operation that needs the machine counts only for a
        // request that arrived there.
        ("POST", None, Some(root)) => {
            crate::transport::socket::post_json(root, path, &headers, &bytes).await?
        }
        ("POST", ..) => crate::transport::http::post_json(&target, &headers, &bytes).await?,
        _ => crate::transport::http::get_json(&target, &headers).await?,
    };
    Ok(reply)
}

// ── through the operator's own node ─────────────────────────────────

const REMOTE_SUBMIT_SERVICE: &str = "service:remote/offline-operations-submit";
const REMOTE_FACTS_SERVICE: &str = "service:remote/offline-operations-facts";
const REMOTE_STATUS_SERVICE: &str = "service:remote/offline-operations-status";

/// One call to a service of the operator's own node, which forwards it to a
/// remote under the operator's delegation. The node's refusal comes back as
/// its stable code and the message that names the cure.
pub(crate) async fn through_own_node(
    app_root: Option<PathBuf>,
    signing_key: Option<PathBuf>,
    service: &str,
    parameters: Value,
) -> Result<Value> {
    let root = ryeos_node::NodeConfig::load_local(app_root)?.app_root;
    let key_path = match signing_key {
        Some(path) => path,
        None => crate::transport::signing::client_signing_key_path(&root)?,
    };
    let signer = crate::transport::signing::Signer::load(&key_path)?;
    let base = crate::transport::http::resolve_daemon_url(&root).await?;
    let discovered = crate::transport::discovery::discover_audience(&base).await?;
    let body = json!({
        "item_ref": service,
        "ref_bindings": {},
        "product_selections": [],
        "parameters": parameters,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let bytes = serde_json::to_vec(&body)?;
    let headers = signer.sign("POST", "/execute", &bytes, &discovered.principal_id)?;
    let target = format!("{}/execute", discovered.base_url.trim_end_matches('/'));
    match crate::transport::http::post_json(&target, &headers, &bytes).await {
        Ok(response) => response
            .get("result")
            .cloned()
            .with_context(|| format!("the node returned no result: {response}")),
        Err(crate::error::CliDispatchError::Transport(
            crate::error::CliTransportError::HttpError { status, body },
        )) => Err(refusal(status, &body)),
        Err(error) => Err(error.into()),
    }
}

/// A refusal from the operator's node as `code: message`, with the remote's
/// own reason when the remote refused the request.
fn refusal(status: u16, body: &str) -> anyhow::Error {
    let Ok(parsed) = serde_json::from_str::<Value>(body) else {
        return anyhow::anyhow!("the node answered HTTP {status}: {body}");
    };
    let text = |field: &str| parsed.get(field).and_then(Value::as_str);
    let code = text("code").or_else(|| text("error_code"));
    let message = text("error").or_else(|| text("message")).unwrap_or(body);
    match (code, text("reason")) {
        (Some(code), Some(reason)) => anyhow::anyhow!("{code} ({reason}): {message}"),
        (Some(code), None) => anyhow::anyhow!("{code}: {message}"),
        _ => anyhow::anyhow!("the node answered HTTP {status}: {message}"),
    }
}

/// A string field of a node's reply, or `unknown`.
fn field_text<'a>(reply: &'a Value, field: &str) -> &'a str {
    reply
        .get(field)
        .and_then(Value::as_str)
        .unwrap_or("unknown")
}

// ── facts of a remote ───────────────────────────────────────────────

/// `ryeos node offline-operation facts --remote <name>`: the remote's facts,
/// read through this operator's own node, as the document `sign --facts`
/// reads.
pub async fn run_remote_facts(
    remote: &str,
    app_root: Option<PathBuf>,
    signing_key: Option<PathBuf>,
    json_output: bool,
    console: &crate::tty::Console,
) -> Result<()> {
    let report = through_own_node(
        app_root,
        signing_key,
        REMOTE_FACTS_SERVICE,
        json!({ "remote": remote }),
    )
    .await?;
    if json_output {
        crate::tty::write_json(&report)?;
        return Ok(());
    }
    let mut banner =
        crate::tty::StatusBanner::new(crate::tty::Tone::Neutral, "OFFLINE-OPERATION FACTS");
    banner.detail = Some(format!(
        "remote {remote}, node {}",
        field_text(&report, "node_fingerprint")
    ));
    if let Some(facts) = report.get("facts").and_then(Value::as_object) {
        banner.rows = facts
            .iter()
            .map(|(fact, value)| {
                crate::tty::Row::key_value(
                    fact.as_str(),
                    value
                        .as_str()
                        .map_or_else(|| value.to_string(), str::to_owned),
                )
            })
            .collect();
    }
    console.status(&banner)?;
    Ok(())
}

// ── submit ───────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node offline-operation submit",
    about = "Send a signed offline-operation request to a running node's route",
    long_about = "The node verifies the request exactly as it will at its next startup and queues it. It applies nothing while running. The node keeps running unless --stop is given; with --stop it makes a plain operator stop, and its supervisor (or the hosting platform) starts it again, which applies the request. The key that authenticates the delivery must be the key that signed the request. With --remote <name> the request and its input files go to this operator's own node, which forwards them to that remote under the operator's stored delegation (`ryeos remote delegate --remote <name> --scopes ryeos.execute.service.offline-operations/submit,...`; with --stop the delegation must also lend `ryeos.execute.service.offline-operations/stop`, and the remote's grant to you and to this node must hold it: a stop is a separate scope from queueing); the remote records the operator as the principal and this node's site as the forwarding node.",
    no_binary_name = true
)]
struct SubmitArgs {
    /// The delivery document `sign` wrote.
    #[arg(long)]
    file: PathBuf,

    /// The node's base URL. Defaults to the daemon of the local app root.
    #[arg(long)]
    url: Option<String>,

    /// Deliver through this operator's own node to the remote of this name,
    /// under the delegation stored for it. The delegation must lend
    /// `ryeos.execute.service.offline-operations/submit`, and with `--stop`
    /// also `ryeos.execute.service.offline-operations/stop`.
    #[arg(long, conflicts_with = "url")]
    remote: Option<String>,

    /// Stop the node once the request is queued, so that it is applied at the
    /// next startup. Without it the node keeps running.
    #[arg(long)]
    stop: bool,

    /// The key authenticating the delivery (PKCS#8 PEM); it must be the key
    /// that signed the request. Defaults to the operator key under the app
    /// root.
    #[arg(long)]
    signing_key: Option<PathBuf>,

    /// App root for the default URL and key.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

pub async fn run_submit(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = crate::lifecycle_commands::parse_or_render_help::<SubmitArgs>(argv, console)?
    else {
        return Ok(());
    };
    let delivery: Delivery = serde_json::from_slice(&read_bytes(&args.file, "delivery")?)
        .with_context(|| format!("parse delivery {}", args.file.display()))?;
    let mut body = serde_json::to_value(&delivery)?;
    if args.stop {
        body["stop"] = json!("now");
    }
    let reply = match &args.remote {
        Some(remote) => {
            body["remote"] = json!(remote);
            let forwarded =
                through_own_node(args.app_root, args.signing_key, REMOTE_SUBMIT_SERVICE, body)
                    .await?;
            forwarded
                .get("result")
                .cloned()
                .context("the node returned no remote result")?
        }
        None => {
            call(
                args.url.as_deref(),
                args.app_root,
                args.signing_key,
                "POST",
                "/offline-operations",
                Some(&body),
            )
            .await?
        }
    };
    if args.json {
        crate::tty::write_json(&reply)?;
        return Ok(());
    }
    let text = |field: &str| field_text(&reply, field);
    let stopping = text("stop") == "requested";
    let mut banner = crate::tty::StatusBanner::new(
        crate::tty::Tone::Good,
        if reply.get("already_queued") == Some(&Value::Bool(true)) {
            "ALREADY QUEUED"
        } else {
            "QUEUED"
        },
    );
    banner.detail = Some(if stopping {
        "the node is stopping; it applies the request when it starts again".to_owned()
    } else {
        "the node keeps running; the request is applied at its next startup".to_owned()
    });
    banner.rows = vec![
        crate::tty::Row::key_value("operation", text("operation")),
        crate::tty::Row::key_value("request", text("request_digest")),
        crate::tty::Row::key_value("ledger head", text("ledger_head")),
    ];
    if let Some(remote) = &args.remote {
        banner
            .rows
            .push(crate::tty::Row::key_value("remote", remote.clone()));
        banner.rows.push(crate::tty::Row::key_value(
            "submitted by",
            text("submitted_by"),
        ));
        banner.rows.push(crate::tty::Row::key_value(
            "delegated via",
            text("delegated_via"),
        ));
    }
    console.status(&banner)?;
    Ok(())
}

// ── list ─────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node offline-operation list",
    about = "Show what a node has queued, applied and refused",
    long_about = "The ledger tip, the requests waiting in the inbox, the newest receipts and the refusals on record. Without --url it reads the volume of the local node, running or not.",
    no_binary_name = true
)]
struct ListArgs {
    /// The node's base URL. Defaults to the local node's volume.
    #[arg(long)]
    url: Option<String>,

    /// Read the remote of this name through this operator's own node, under
    /// the delegation stored for it. The delegation must lend
    /// `ryeos.execute.service.offline-operations/status`.
    #[arg(long, conflicts_with = "url")]
    remote: Option<String>,

    /// The key authenticating the call. Defaults to the operator key under
    /// the app root.
    #[arg(long)]
    signing_key: Option<PathBuf>,

    /// App root of the local node.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

pub async fn run_list(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = crate::lifecycle_commands::parse_or_render_help::<ListArgs>(argv, console)?
    else {
        return Ok(());
    };
    let report = match (&args.remote, &args.url) {
        (Some(remote), _) => {
            through_own_node(
                args.app_root,
                args.signing_key,
                REMOTE_STATUS_SERVICE,
                json!({ "remote": remote }),
            )
            .await?
        }
        (None, Some(url)) => {
            call(
                Some(url.as_str()),
                args.app_root,
                args.signing_key,
                "GET",
                "/offline-operations",
                None,
            )
            .await?
        }
        (None, None) => {
            let app_root = ryeos_node::NodeConfig::load_local(args.app_root)?.app_root;
            ryeos_node::offline_operation::deliver::local_status_report(&app_root)?
        }
    };
    if args.json {
        crate::tty::write_json(&report)?;
        return Ok(());
    }
    let list = |field: &str| {
        report
            .get(field)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let cell = |item: &Value, field: &str| {
        item.get(field)
            .map(|value| {
                value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned)
            })
            .unwrap_or_default()
    };
    let mut banner = crate::tty::StatusBanner::new(crate::tty::Tone::Neutral, "OFFLINE OPERATIONS");
    banner.detail = report
        .get("node_fingerprint")
        .and_then(Value::as_str)
        .map(str::to_owned);
    banner.rows = vec![
        crate::tty::Row::key_value("ledger head", cell(&report, "ledger_head")),
        crate::tty::Row::key_value("receipts applied", cell(&report, "ledger_sequence")),
    ];
    for item in list("queued") {
        banner.rows.push(crate::tty::Row::key_value(
            "queued",
            format!(
                "{} {}",
                cell(&item, "operation"),
                cell(&item, "request_digest")
            ),
        ));
    }
    for item in list("receipts") {
        banner.rows.push(crate::tty::Row::key_value(
            format!("receipt {}", cell(&item, "sequence")),
            receipt_line(&item),
        ));
    }
    for item in list("refusals") {
        banner.rows.push(crate::tty::Row::key_value(
            "refused",
            format!(
                "{} x{} {}",
                cell(&item, "reason"),
                cell(&item, "occurrences"),
                cell(&item, "request_digest")
            ),
        ));
    }
    console.status(&banner)?;
    Ok(())
}

/// One receipt as the status prints it. A receipt whose result records a
/// refusal says so, with its closed code, ahead of the request digest: the
/// request was consumed and the operation did nothing. A plan stopped
/// part-way also names the stage that stopped it, the bundles it installed and
/// those still staged.
fn receipt_line(item: &Value) -> String {
    let text = |field: &str| item.get(field).and_then(Value::as_str).unwrap_or_default();
    let names = |field: &str| {
        item.get(field)
            .and_then(Value::as_array)
            .map(|names| {
                names
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|joined| !joined.is_empty())
            .unwrap_or_else(|| "none".to_owned())
    };
    let outcome = match (text("outcome"), text("code"), text("stopped_at")) {
        ("", _, _) => String::new(),
        (outcome, "", _) => format!("{outcome} "),
        (outcome, code, "") => format!("{outcome} ({code}) "),
        (outcome, code, stopped_at) => format!(
            "{outcome} ({code} at {stopped_at}; applied: {}; still staged: {}) ",
            names("applied"),
            names("still_staged")
        ),
    };
    format!("{} {outcome}{}", text("operation"), text("request_digest"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_receipt_prints_its_outcome_and_code() {
        let refused = json!({
            "operation": "node.bundle.apply-staged",
            "request_digest": "abc",
            "outcome": "refused",
            "code": "tree_digest_mismatch",
        });
        assert_eq!(
            receipt_line(&refused),
            "node.bundle.apply-staged refused (tree_digest_mismatch) abc"
        );
        let applied = json!({
            "operation": "node.bundle.apply-staged",
            "request_digest": "abc",
            "outcome": "applied",
            "code": null,
        });
        assert_eq!(
            receipt_line(&applied),
            "node.bundle.apply-staged applied abc"
        );
        let plain = json!({ "operation": "node.allow-restart", "request_digest": "abc" });
        assert_eq!(receipt_line(&plain), "node.allow-restart abc");
    }

    #[test]
    fn a_partially_applied_plan_names_the_stopping_stage_and_both_sides() {
        let partial = json!({
            "operation": "node.bundle.apply-staged-plan",
            "request_digest": "abc",
            "outcome": "partially_applied",
            "code": "lane_refused",
            "stopped_at": "chain-mid",
            "applied": ["chain-base"],
            "still_staged": ["chain-mid", "chain-top"],
        });
        assert_eq!(
            receipt_line(&partial),
            "node.bundle.apply-staged-plan partially_applied (lane_refused at chain-mid; \
             applied: chain-base; still staged: chain-mid, chain-top) abc"
        );
        let first_refused = json!({
            "operation": "node.bundle.apply-staged-plan",
            "request_digest": "abc",
            "outcome": "partially_applied",
            "code": "lane_refused",
            "stopped_at": "chain-base",
            "applied": [],
            "still_staged": ["chain-base"],
        });
        assert_eq!(
            receipt_line(&first_refused),
            "node.bundle.apply-staged-plan partially_applied (lane_refused at chain-base; \
             applied: none; still staged: chain-base) abc"
        );
    }

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn the_signer_authority_comes_from_facts_read_for_this_key() {
        let key = "a".repeat(64);
        let local = json!({ "signer": { "fingerprint": key, "local_operator": true } });
        assert!(signer_authority(&local, &key).unwrap().is_none());

        let remote = json!({ "signer": {
            "fingerprint": key,
            "local_operator": false,
            "principal_class": "remote_principal",
            "grant_digest": "b".repeat(64),
            "origin_site_id": "site:origin-a",
        }});
        let signer = signer_authority(&remote, &key).unwrap().unwrap();
        assert_eq!(signer.grant_digest, "b".repeat(64));
        assert_eq!(signer.origin_site_id, "site:origin-a");

        let refused = |report: Value| signer_authority(&report, &key).unwrap_err().to_string();
        assert!(refused(json!({ "facts": {} })).starts_with(FACTS_WITHOUT_SIGNER));
        assert!(
            refused(json!({ "signer": { "fingerprint": "c".repeat(64), "local_operator": true } }))
                .starts_with(FACTS_FOR_ANOTHER_SIGNER)
        );
        let ungranted = refused(json!({ "signer": {
            "fingerprint": key,
            "local_operator": false,
            "grant_digest": null,
            "grant_error": "the grant expired",
        }}));
        assert!(ungranted.starts_with(SIGNER_UNGRANTED), "{ungranted}");
        assert!(ungranted.contains("the grant expired"), "{ungranted}");
        let unbound = refused(json!({ "signer": {
            "fingerprint": key,
            "local_operator": false,
            "principal_class": "local_client",
            "grant_digest": "b".repeat(64),
            "origin_site_id": null,
        }}));
        assert!(unbound.starts_with(SIGNER_UNGRANTED), "{unbound}");
    }

    #[test]
    fn a_grant_digest_is_not_an_argument() {
        assert!(
            SignArgs::try_parse_from(argv(&[
                "--operation",
                "node.allow-restart",
                "--facts",
                "facts.json",
                "--grant-digest",
                "abc",
            ]))
            .is_err()
        );
    }

    #[test]
    fn facts_come_from_a_file_or_a_node_not_both() {
        assert!(
            SignArgs::try_parse_from(argv(&[
                "--operation",
                "node.allow-restart",
                "--facts",
                "facts.json",
                "--from-node",
                "/srv/node",
            ]))
            .is_err()
        );
    }

    #[test]
    fn a_pair_names_both_sides() {
        assert_eq!(split_pair("a=b", "--input").unwrap(), ("a", "b"));
        assert!(split_pair("a", "--input").is_err());
        assert!(split_pair("=b", "--input").is_err());
        assert!(split_pair("a=", "--input").is_err());
    }

    #[test]
    fn a_remote_delivery_names_no_url() {
        let remote =
            SubmitArgs::try_parse_from(argv(&["--file", "d.json", "--remote", "hosted"])).unwrap();
        assert_eq!(remote.remote.as_deref(), Some("hosted"));
        assert!(
            SubmitArgs::try_parse_from(argv(&[
                "--file",
                "d.json",
                "--remote",
                "hosted",
                "--url",
                "https://hosted.example",
            ]))
            .is_err()
        );
        assert!(
            ListArgs::try_parse_from(argv(&[
                "--remote",
                "hosted",
                "--url",
                "https://hosted.example",
            ]))
            .is_err()
        );
    }

    #[test]
    fn a_refusal_reads_as_its_code_and_cure() {
        let refused = refusal(
            403,
            r#"{"code":"remote_offline_operation_refused","reason":"stale_ledger_head","error":"remote `hosted` refused the request: sign again"}"#,
        );
        assert_eq!(
            refused.to_string(),
            "remote_offline_operation_refused (stale_ledger_head): remote `hosted` refused the request: sign again"
        );
        let missing = refusal(
            403,
            r#"{"code":"remote_delegation_missing","error":"sign one with `ryeos remote delegate --remote hosted`"}"#,
        );
        assert!(
            missing
                .to_string()
                .starts_with("remote_delegation_missing: ")
        );
        let plain = refusal(502, "Bad Gateway");
        assert!(plain.to_string().contains("HTTP 502"));
    }

    #[test]
    fn only_the_stop_flag_asks_the_node_to_stop() {
        let plain = SubmitArgs::try_parse_from(argv(&["--file", "d.json"])).unwrap();
        assert!(!plain.stop);
        let stopping = SubmitArgs::try_parse_from(argv(&["--file", "d.json", "--stop"])).unwrap();
        assert!(stopping.stop);
    }
}
