//! `ryeos trust {pin,scope,retire,revoke,succeed}`: request builders for the
//! signed offline trust operations.
//!
//! Each verb turns its flags into an operation, arguments and inputs and
//! applies it to the stopped local node through the same library the daemon
//! uses at startup. A running node refuses with `node_running_trust_change`,
//! except `trust pin`, which signs its request with the node's operator key
//! and queues it in the node's inbox for the next start.
//! `ryeos trust list` and `ryeos trust show` are read-only service commands
//! and are not handled here.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Parser;
use serde_json::json;

use crate::lifecycle_commands::parse_or_render_help;

/// Largest trust or succession document the verbs read; the operations'
/// input slots allow the same.
const DOCUMENT_MAX_BYTES: u64 = 16 * 1024;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos trust pin",
    about = "Pin a signer key, naming the fingerprint you expect it to have",
    long_about = "Pins one signer key. You give the key (--from a PUBLISHER_TRUST.toml, or --key as base64) and the fingerprint you expect it to have (--publisher fp:<64 hex>), which you must obtain from the signer out of band: a fingerprint a publication or pull refusal delivered proves nothing about who the signer is. The pin is refused, and nothing is signed, unless the key hashes to that fingerprint. On a stopped node the pin applies now. On a running node it is signed with the node's operator key and queued; it applies at the next restart, and --restart also queues the clearing of a restart inhibition. A publisher is pinned for bundle space and every kind, and for exactly the bundle-id first segments you give with --namespace (required, repeatable, no wildcard) and the runtime authority you grant per namespace with --runtime-authority <namespace>:<kind> (none unless named; kinds: runtime_vault, bundle_events, state_home, item_authoring, project_snapshots, route_capabilities, operator_vault); a bundle outside that is refused at install. A claims list in the signer document is shown as data and never applied. A project author defaults to project space, limited to the --project identities given (pid:v1:<owner>/<name>, or own:<name> for the signer's own key).",
    no_binary_name = true,
    group(clap::ArgGroup::new("key_source").required(true).multiple(false).args(["from", "key"]))
)]
struct PinArgs {
    /// The fingerprint you expect the key to have, as `fp:<64 hex digits>`,
    /// obtained from the signer out of band.
    #[arg(long = "publisher")]
    publisher: String,

    /// The signer's PUBLISHER_TRUST.toml.
    #[arg(long = "from")]
    from: Option<PathBuf>,

    /// The signer's public key, standard base64 of the 32 key bytes (an
    /// `ed25519:` prefix is accepted).
    #[arg(long = "key")]
    key: Option<String>,

    /// Owner label recorded with a key given by --key.
    #[arg(long, default_value = "pinned signer")]
    label: String,

    /// publisher, operator, project_author or authoring.
    #[arg(long)]
    role: String,

    /// Project the signer may sign for (repeatable): pid:v1:<owner>/<name>, or
    /// own:<name> for a project the signer's own key owns.
    #[arg(long = "project", action = clap::ArgAction::Append)]
    projects: Vec<String>,

    /// Space the signer may sign in: bundle, project or node (repeatable).
    #[arg(long = "space", action = clap::ArgAction::Append)]
    spaces: Vec<String>,

    /// Item kind the signer may sign (repeatable); default every kind.
    #[arg(long = "kind", action = clap::ArgAction::Append)]
    kinds: Vec<String>,

    /// Bundle-id first segment the publisher may supply on this node
    /// (repeatable). Required for --role publisher; there is no wildcard.
    /// Only what you pass here is pinned: a signer document's own request is
    /// shown and never applied.
    #[arg(long = "namespace", action = clap::ArgAction::Append)]
    namespaces: Vec<String>,

    /// Runtime authority a publisher's bundles may declare, granted per
    /// namespace and written `<namespace>:<kind>` (repeatable). The
    /// namespace must be one given with --namespace. Kinds: runtime_vault,
    /// bundle_events, state_home, item_authoring, project_snapshots,
    /// route_capabilities, operator_vault. None by default.
    #[arg(long = "runtime-authority", action = clap::ArgAction::Append)]
    runtime_authority: Vec<String>,

    /// On a running node, also queue the clearing of a restart inhibition so
    /// the restart that applies the pin may proceed.
    #[arg(long)]
    restart: bool,

    /// How long a queued request stays valid, in minutes. Defaults to 60; at
    /// most 1440.
    #[arg(long)]
    lifetime_minutes: Option<u32>,

    #[arg(long)]
    app_root: Option<PathBuf>,

    #[arg(long)]
    json: bool,
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos trust scope",
    about = "Narrow or widen the scope of a pinned signer",
    long_about = "Replaces the spaces, kinds and projects a pinned signer may sign for. Flags left out keep the record's current values; give --project pid:v1:<owner>/<name> (or own:<name>) to replace the project list, or --any-project to clear it so the signer may sign for every project. A scope without project space carries no projects. An authoring key's scope does not decide trust (endorsements do), so for it the verb takes no scope flags and restores the authoring scope: project space, no kinds.",
    no_binary_name = true
)]
struct ScopeArgs {
    /// Fingerprint of the pinned signer.
    fingerprint: String,

    #[arg(long = "space", action = clap::ArgAction::Append)]
    spaces: Vec<String>,

    #[arg(long = "kind", action = clap::ArgAction::Append)]
    kinds: Vec<String>,

    #[arg(long = "project", action = clap::ArgAction::Append)]
    projects: Vec<String>,

    /// Replace the publisher's bundle-id first segments (repeatable); give
    /// every segment it should keep. Left out keeps the current list.
    #[arg(long = "namespace", action = clap::ArgAction::Append)]
    namespaces: Vec<String>,

    /// Replace the publisher's runtime authority grants, each written
    /// `<namespace>:<kind>` (repeatable); give every grant it should keep.
    /// Left out keeps the current grants.
    #[arg(long = "runtime-authority", action = clap::ArgAction::Append)]
    runtime_authority: Vec<String>,

    /// Clear the project list: the signer may sign for every project.
    #[arg(long, conflicts_with = "projects")]
    any_project: bool,

    #[arg(long)]
    app_root: Option<PathBuf>,

    #[arg(long)]
    json: bool,
}

/// The project list a scope change writes: cleared by `--any-project`,
/// replaced by `--project`, otherwise the record's current list.
fn scope_projects(args: &ScopeArgs, current: &[String]) -> Vec<String> {
    if args.any_project {
        Vec::new()
    } else if args.projects.is_empty() {
        current.to_vec()
    } else {
        args.projects.clone()
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos trust retire",
    about = "Retire a pinned signer: it still verifies existing items",
    no_binary_name = true
)]
struct RetireArgs {
    fingerprint: String,
    #[arg(long)]
    app_root: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos trust revoke",
    about = "Revoke a pinned signer: it verifies nothing, permanently",
    no_binary_name = true
)]
struct RevokeArgs {
    fingerprint: String,
    #[arg(long)]
    app_root: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos trust succeed",
    about = "Replace a pinned signer by the key named in a statement the old key signed",
    long_about = "The new key takes over the old record's role and scope and the old record is retired.",
    no_binary_name = true
)]
struct SucceedArgs {
    /// The signed succession statement.
    #[arg(long = "from")]
    from: PathBuf,

    /// Fingerprint of the key being replaced.
    #[arg(long = "old")]
    old: String,

    #[arg(long)]
    app_root: Option<PathBuf>,

    #[arg(long)]
    json: bool,
}

fn app_root(explicit: Option<PathBuf>) -> Result<PathBuf> {
    Ok(ryeos_node::NodeConfig::load_local(explicit)?.app_root)
}

fn refuse_running(app_root: &std::path::Path) -> Result<()> {
    ryeos_node::trust_registry::refuse_while_running(app_root).map_err(anyhow::Error::new)
}

fn report(
    console: &crate::tty::Console,
    json: bool,
    verb: &str,
    result: &serde_json::Value,
) -> Result<()> {
    if json {
        return crate::tty::write_json(
            &json!({ "status": "applied", "verb": verb, "result": result }),
        )
        .map_err(Into::into);
    }
    let written = result["events_written"].as_u64().unwrap_or(0);
    let records = result["records"].as_array().cloned().unwrap_or_default();
    if written == 0 {
        console.text(&format!(
            "trust {verb}: registry already holds the requested state\n"
        ))?;
    }
    for record in &records {
        console.text(&format!(
            "{} {} ({}, {})\n",
            record["fingerprint"].as_str().unwrap_or("?"),
            record["label"].as_str().unwrap_or("?"),
            record["role"].as_str().unwrap_or("?"),
            record["status"].as_str().unwrap_or("?"),
        ))?;
    }
    console.text(&format!(
        "registry digest {}\n",
        result["registry_digest"].as_str().unwrap_or("?")
    ))?;
    Ok(())
}

pub fn run(verb: &str, argv: &[String], console: &crate::tty::Console) -> Result<()> {
    match verb {
        "pin" => run_pin(argv, console),
        "scope" => run_scope(argv, console),
        "retire" => run_fingerprint::<RetireArgs>(argv, console, "retire", "node.trust.retire"),
        "revoke" => run_fingerprint::<RevokeArgs>(argv, console, "revoke", "node.trust.revoke"),
        "succeed" => run_succeed(argv, console),
        other => bail!("unknown trust verb `{other}`"),
    }
}

/// What a delivered signer document asks for. Shown to the operator as data;
/// no field of it ever reaches the pin's arguments.
#[derive(Debug, Default, PartialEq, Eq)]
struct DeliveredRequest {
    namespaces: Vec<String>,
    runtime_authority: Vec<String>,
}

impl DeliveredRequest {
    fn from_document(doc: &ryeos_engine::trust::PublisherTrustDoc) -> Self {
        Self {
            namespaces: doc.namespaces.clone(),
            runtime_authority: ryeos_engine::trust::runtime_authority_grants(
                &doc.runtime_authority,
            ),
        }
    }

    /// The note printed before a pin applies, or `None` when the document
    /// asks for nothing.
    fn note(&self) -> Option<String> {
        if self.namespaces.is_empty() && self.runtime_authority.is_empty() {
            return None;
        }
        Some(format!(
            "the signer document requests namespaces [{}] and runtime authority [{}]. That is \
             data the signer wrote, not a decision: nothing of it is pinned. This pin applies \
             only the --namespace and --runtime-authority you passed\n",
            self.namespaces.join(", "),
            self.runtime_authority.join(", ")
        ))
    }
}

/// The signer trust document a pin carries, the fingerprint its key has, and
/// what the document requests, from `--from` or `--key`.
fn pin_signer_document(args: &PinArgs) -> Result<(Vec<u8>, String, DeliveredRequest)> {
    use base64::Engine as _;
    if let Some(path) = &args.from {
        let bytes =
            crate::offline_apply::read_input(path, "signer trust document", DOCUMENT_MAX_BYTES)?;
        let text = std::str::from_utf8(&bytes).context("the signer trust document is not UTF-8")?;
        let doc = ryeos_engine::trust::PublisherTrustDoc::parse(text)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        let key = doc
            .decode_verifying_key()
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        let request = DeliveredRequest::from_document(&doc);
        return Ok((
            bytes,
            ryeos_engine::trust::compute_fingerprint(&key),
            request,
        ));
    }
    let given = args.key.as_deref().context("give --from or --key")?;
    let encoded = given.strip_prefix("ed25519:").unwrap_or(given);
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .context("trust_pin_key_invalid: --key is not standard base64")?;
    let array: [u8; 32] = decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("trust_pin_key_invalid: --key is not a 32-byte public key"))?;
    let key = lillux::crypto::VerifyingKey::from_bytes(&array).map_err(|_| {
        anyhow::anyhow!("trust_pin_key_invalid: --key is not an Ed25519 public key")
    })?;
    let fingerprint = ryeos_engine::trust::compute_fingerprint(&key);
    let document = ryeos_engine::trust::PublisherTrustDoc {
        public_key: format!("ed25519:{encoded}"),
        fingerprint: fingerprint.clone(),
        owner: args.label.clone(),
        namespaces: Vec::new(),
        runtime_authority: std::collections::BTreeMap::new(),
    };
    Ok((
        document.to_toml().into_bytes(),
        fingerprint,
        DeliveredRequest::default(),
    ))
}

/// The fingerprint `--publisher` names, refused unless it is the one form
/// `fp:<64 hex>`. A placeholder never parses, so a command copied with its
/// placeholder intact does not run.
fn expected_fingerprint(args: &PinArgs) -> Result<String> {
    ryeos_engine::trust::parse_publisher_fingerprint(&args.publisher).with_context(|| {
        format!(
            "trust_pin_fingerprint_invalid: --publisher `{}` is not fp:<64 lowercase hex digits>. \
             Give the fingerprint you obtained from the publisher, out of band",
            args.publisher
        )
    })
}

/// Everything about a pin that can be refused before anything is signed or
/// applied: the expected fingerprint's form, the key, the fingerprint match
/// and the arguments. The arguments' claims are exactly the flags passed,
/// never the signer document's request, which is returned beside them only
/// to be shown.
fn prepare_pin(
    args: &PinArgs,
) -> Result<(
    ryeos_node::offline_operation::handlers::TrustPinArguments,
    Vec<u8>,
    DeliveredRequest,
)> {
    let expected = expected_fingerprint(args)?;
    let (document, found, delivered) = pin_signer_document(args)?;
    if found != expected {
        bail!(
            "trust_pin_fingerprint_mismatch: the key has fingerprint fp:{found}, not the \
             expected fp:{expected}. Nothing was pinned"
        );
    }
    let arguments = ryeos_node::offline_operation::handlers::TrustPinArguments {
        role: args.role.clone(),
        expected_fingerprint: expected,
        spaces: args.spaces.clone(),
        kinds: args.kinds.clone(),
        projects: args.projects.clone(),
        namespaces: args.namespaces.clone(),
        runtime_authority: args.runtime_authority.clone(),
    };
    arguments.validate()?;
    Ok((arguments, document, delivered))
}

fn run_pin(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<PinArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = app_root(args.app_root.clone())?;
    let (arguments, document, delivered) = prepare_pin(&args)?;
    if !args.json
        && let Some(note) = delivered.note()
    {
        console.text(&note)?;
    }
    if refuse_running(&app_root).is_err() {
        return queue_pin(&args, &app_root, arguments, document, console);
    }
    if args.restart {
        bail!(
            "trust_pin_restart_needs_running_node: --restart queues a request for a running node; this node is stopped and the pin applies now"
        );
    }
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.trust.pin",
        serde_json::to_value(arguments)?,
        BTreeMap::from([("signer".to_owned(), document)]),
        BTreeMap::new(),
    )?;
    report(console, args.json, "pin", &applied.result)
}

/// A pin on a running node: signed with the node's operator key and queued in
/// its inbox, applied at the next restart. Only a publisher key is pinned this
/// way, and only into bundle space.
fn queue_pin(
    args: &PinArgs,
    app_root: &std::path::Path,
    arguments: ryeos_node::offline_operation::handlers::TrustPinArguments,
    document: Vec<u8>,
    console: &crate::tty::Console,
) -> Result<()> {
    if arguments.role != "publisher"
        || !(arguments.spaces.is_empty() || arguments.spaces == ["bundle"])
        || !arguments.projects.is_empty()
    {
        bail!(
            "trust_pin_queue_publisher_only: a pin queued on a running node is a publisher key in bundle space; stop the node to pin another role or scope"
        );
    }
    // The inhibition is cleared first: a pin applies as an authority-bearing
    // change that ends the startup's application of later requests.
    let restart = if args.restart {
        Some(crate::lifecycle_registry::queue_request(
            app_root,
            None,
            args.lifetime_minutes,
            "node.allow-restart",
            serde_json::json!({}),
            BTreeMap::new(),
        )?)
    } else {
        None
    };
    let accepted = crate::lifecycle_registry::queue_request(
        app_root,
        None,
        args.lifetime_minutes,
        "node.trust.pin",
        serde_json::to_value(&arguments)?,
        BTreeMap::from([("signer".to_owned(), document)]),
    )?;
    if args.json {
        return crate::tty::write_json(&json!({
            "status": "queued",
            "operation": accepted.operation,
            "request_digest": accepted.request_digest,
            "already_queued": accepted.already_queued,
            "restart_request_digest": restart.as_ref().map(|restart| restart.request_digest.clone()),
            "applies": "at the next restart",
        }))
        .map_err(Into::into);
    }
    console.text(&format!(
        "queued; applies at the next restart\nrequest {}\n",
        accepted.request_digest
    ))?;
    if let Some(restart) = restart {
        console.text(&format!(
            "queued; restart inhibition cleared at the next restart\nrequest {}\n",
            restart.request_digest
        ))?;
    }
    Ok(())
}

fn run_scope(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<ScopeArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = app_root(args.app_root.clone())?;
    refuse_running(&app_root)?;
    let view = ryeos_node::trust_registry::load_view(&app_root)?;
    let current = view
        .records
        .iter()
        .find(|record| record.fingerprint == args.fingerprint)
        .with_context(|| {
            format!(
                "trust_signer_unknown: no signer {} is pinned. List signers with `ryeos trust list`",
                args.fingerprint
            )
        })?;
    if current.role == ryeos_engine::trust::SignerRole::Authoring {
        if !(args.spaces.is_empty()
            && args.kinds.is_empty()
            && args.projects.is_empty()
            && args.namespaces.is_empty()
            && args.runtime_authority.is_empty()
            && !args.any_project)
        {
            bail!(
                "trust_authoring_scope_retired: signer {} is an authoring key; its registry \
                 scope does not decide trust, so it takes no scope flags. What it signs is \
                 trusted through `ryeos endorse`. Run `ryeos trust scope {}` with no flags to \
                 restore its authoring scope",
                args.fingerprint,
                args.fingerprint
            );
        }
        let default = ryeos_engine::trust::SignerScope::authoring_default();
        let arguments = ryeos_node::offline_operation::handlers::TrustScopeArguments {
            fingerprint: args.fingerprint.clone(),
            spaces: default
                .spaces
                .iter()
                .map(|space| space.as_str().to_owned())
                .collect(),
            kinds: default.kinds,
            projects: Vec::new(),
            namespaces: Vec::new(),
            runtime_authority: Vec::new(),
        };
        arguments.validate()?;
        let host = crate::offline_apply::CliHost::new();
        let applied = host.apply(
            &app_root,
            "node.trust.scope",
            serde_json::to_value(arguments)?,
            BTreeMap::new(),
            BTreeMap::new(),
        )?;
        return report(console, args.json, "scope", &applied.result);
    }
    let spaces = if args.spaces.is_empty() {
        current
            .scope
            .spaces
            .iter()
            .map(|s| s.as_str().to_owned())
            .collect()
    } else {
        args.spaces.clone()
    };
    let kinds = if args.kinds.is_empty() {
        current.scope.kinds.clone()
    } else {
        args.kinds.clone()
    };
    let current_projects = current
        .scope
        .projects
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    // Projects mean nothing outside project space: a scope that leaves
    // project space drops them rather than carrying them, and never becomes
    // an all-projects scope.
    let adds_project_space = spaces.iter().any(|space| space == "project")
        && !current
            .scope
            .spaces
            .contains(&ryeos_engine::trust::SignerSpace::Project);
    if adds_project_space && args.projects.is_empty() && !args.any_project {
        bail!(
            "trust_scope_invalid: adding the project space needs --project pid:v1:<owner>/<name> \
             (or own:<name>), or --any-project to sign for every project"
        );
    }
    let projects = if spaces.iter().any(|space| space == "project") {
        scope_projects(&args, &current_projects)
    } else {
        if !args.projects.is_empty() {
            bail!("trust_scope_invalid: --project needs the project space");
        }
        Vec::new()
    };
    let namespaces = if args.namespaces.is_empty() {
        current.scope.namespaces.clone()
    } else {
        args.namespaces.clone()
    };
    let runtime_authority = if args.runtime_authority.is_empty() {
        ryeos_engine::trust::runtime_authority_grants(&current.scope.runtime_authority)
    } else {
        args.runtime_authority.clone()
    };
    let arguments = ryeos_node::offline_operation::handlers::TrustScopeArguments {
        fingerprint: args.fingerprint.clone(),
        spaces,
        kinds,
        projects,
        namespaces,
        runtime_authority,
    };
    arguments.validate()?;
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.trust.scope",
        serde_json::to_value(arguments)?,
        BTreeMap::new(),
        BTreeMap::new(),
    )?;
    report(console, args.json, "scope", &applied.result)
}

trait FingerprintArgs: Parser {
    fn fingerprint(&self) -> &str;
    fn app_root(&self) -> Option<PathBuf>;
    fn json(&self) -> bool;
}

macro_rules! fingerprint_args {
    ($name:ident) => {
        impl FingerprintArgs for $name {
            fn fingerprint(&self) -> &str {
                &self.fingerprint
            }
            fn app_root(&self) -> Option<PathBuf> {
                self.app_root.clone()
            }
            fn json(&self) -> bool {
                self.json
            }
        }
    };
}
fingerprint_args!(RetireArgs);
fingerprint_args!(RevokeArgs);

fn run_fingerprint<A: FingerprintArgs>(
    argv: &[String],
    console: &crate::tty::Console,
    verb: &str,
    operation: &str,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<A>(argv, console)? else {
        return Ok(());
    };
    let app_root = app_root(args.app_root())?;
    refuse_running(&app_root)?;
    let arguments = ryeos_node::offline_operation::handlers::TrustFingerprintArguments {
        fingerprint: args.fingerprint().to_owned(),
    };
    arguments.validate()?;
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        operation,
        serde_json::to_value(arguments)?,
        BTreeMap::new(),
        BTreeMap::new(),
    )?;
    report(console, args.json(), verb, &applied.result)
}

fn run_succeed(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<SucceedArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = app_root(args.app_root.clone())?;
    refuse_running(&app_root)?;
    let statement =
        crate::offline_apply::read_input(&args.from, "succession statement", DOCUMENT_MAX_BYTES)?;
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.trust.succeed",
        serde_json::to_value(
            ryeos_node::offline_operation::handlers::TrustSucceedArguments {
                old_fingerprint: args.old.clone(),
            },
        )?,
        BTreeMap::from([("succession".to_owned(), statement)]),
        BTreeMap::new(),
    )?;
    report(console, args.json, "succeed", &applied.result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_scope_keeps_replaces_or_clears_the_project_list() {
        let parse = |argv: &[&str]| {
            ScopeArgs::try_parse_from(argv.iter().map(|arg| arg.to_string())).unwrap()
        };
        let current = vec!["own:alpha".to_owned()];
        assert_eq!(scope_projects(&parse(&["fp"]), &current), current);
        assert_eq!(
            scope_projects(&parse(&["fp", "--project", "own:beta"]), &current),
            vec!["own:beta".to_owned()]
        );
        assert!(scope_projects(&parse(&["fp", "--any-project"]), &current).is_empty());
        assert!(
            ScopeArgs::try_parse_from(["fp", "--any-project", "--project", "own:beta"]).is_err()
        );
    }

    #[test]
    fn refuse_running_reports_a_held_state_lock() {
        let root = tempfile::tempdir().unwrap();
        let _held = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(root.path()),
        )
        .unwrap();
        let error = refuse_running(root.path()).unwrap_err();
        assert!(error.to_string().contains("node_running_trust_change"));
        assert!(
            error
                .to_string()
                .contains("offline-operation submit --stop")
        );
    }

    fn key_text(seed: u8) -> (String, String) {
        use base64::Engine as _;
        let key = lillux::crypto::SigningKey::from_bytes(&[seed; 32]).verifying_key();
        (
            base64::engine::general_purpose::STANDARD.encode(key.as_bytes()),
            ryeos_engine::trust::compute_fingerprint(&key),
        )
    }

    fn pin_args(argv: &[&str]) -> Result<PinArgs, clap::Error> {
        PinArgs::try_parse_from(argv.iter().map(|arg| arg.to_string()))
    }

    #[test]
    fn a_pin_needs_the_expected_fingerprint_and_exactly_one_key_source() {
        let (key, fingerprint) = key_text(5);
        let publisher = format!("fp:{fingerprint}");
        assert!(pin_args(&["--role", "publisher", "--key", &key]).is_err());
        assert!(pin_args(&["--role", "publisher", "--publisher", &publisher]).is_err());
        assert!(
            pin_args(&[
                "--role",
                "publisher",
                "--publisher",
                &publisher,
                "--key",
                &key,
                "--from",
                "x.toml"
            ])
            .is_err()
        );
        assert!(
            pin_args(&[
                "--role",
                "publisher",
                "--publisher",
                &publisher,
                "--key",
                &key
            ])
            .is_ok()
        );
        assert!(
            pin_args(&[
                "--role",
                "publisher",
                "--publisher",
                &publisher,
                "--from",
                "x.toml"
            ])
            .is_ok()
        );
    }

    #[test]
    fn a_pin_whose_key_has_another_fingerprint_is_refused_before_anything_is_signed() {
        let (key, _) = key_text(5);
        let (_, other) = key_text(6);
        let args = pin_args(&[
            "--role",
            "publisher",
            "--publisher",
            &format!("fp:{other}"),
            "--key",
            &key,
        ])
        .unwrap();
        let error = prepare_pin(&args).unwrap_err();
        assert!(
            error.to_string().contains("trust_pin_fingerprint_mismatch"),
            "{error:#}"
        );
    }

    #[test]
    fn a_pin_whose_key_matches_the_expected_fingerprint_is_prepared() {
        let (key, fingerprint) = key_text(5);
        let args = pin_args(&[
            "--role",
            "publisher",
            "--publisher",
            &format!("fp:{fingerprint}"),
            "--key",
            &key,
            "--namespace",
            "demo",
            "--runtime-authority",
            "demo:state_home",
        ])
        .unwrap();
        let (arguments, document, _) = prepare_pin(&args).unwrap();
        assert_eq!(arguments.expected_fingerprint, fingerprint);
        assert_eq!(arguments.namespaces, vec!["demo"]);
        assert_eq!(arguments.runtime_authority, vec!["demo:state_home"]);
        let doc =
            ryeos_engine::trust::PublisherTrustDoc::parse(std::str::from_utf8(&document).unwrap())
                .unwrap();
        assert_eq!(doc.fingerprint, fingerprint);
    }

    /// The command a pull refusal prints carries `--publisher <placeholder>`,
    /// and the CLI's own parser and fingerprint check refuse it: the command
    /// does not run as printed.
    #[test]
    fn the_command_a_pull_refusal_prints_does_not_run_as_printed() {
        let (key, _) = key_text(5);
        let printed = format!(
            "--role publisher --key {key} --publisher <fingerprint you obtained from the publisher, out of band> --namespace <segment> [--runtime-authority <namespace>:<kind>]"
        );
        // As a shell would split it, the placeholder is several words and the
        // parser refuses the extra ones; as one word it is not a fingerprint.
        let words: Vec<String> = printed.split_whitespace().map(str::to_owned).collect();
        assert!(PinArgs::try_parse_from(&words).is_err());
        let one_word = vec![
            "--role".to_owned(),
            "publisher".to_owned(),
            "--key".to_owned(),
            key,
            "--publisher".to_owned(),
            "<fingerprint you obtained from the publisher, out of band>".to_owned(),
            "--namespace".to_owned(),
            "<segment>".to_owned(),
        ];
        let parsed = PinArgs::try_parse_from(&one_word).unwrap();
        let error = prepare_pin(&parsed).unwrap_err();
        assert!(
            error.to_string().contains("trust_pin_fingerprint_invalid"),
            "{error:#}"
        );
    }

    #[test]
    fn a_publisher_pin_without_a_namespace_is_refused() {
        let (key, fingerprint) = key_text(5);
        let args = pin_args(&[
            "--role",
            "publisher",
            "--publisher",
            &format!("fp:{fingerprint}"),
            "--key",
            &key,
        ])
        .unwrap();
        let error = prepare_pin(&args).unwrap_err();
        assert!(
            error.to_string().contains("trust_scope_invalid"),
            "{error:#}"
        );
        assert!(error.to_string().contains("--namespace"), "{error:#}");
    }

    #[test]
    fn the_flags_are_never_filled_from_a_delivered_document() {
        use ryeos_engine::trust::{PublisherTrustDoc, RuntimeAuthorityKind};
        let (key, fingerprint) = key_text(5);
        let doc = PublisherTrustDoc {
            public_key: format!("ed25519:{key}"),
            fingerprint: fingerprint.clone(),
            owner: "delivered".to_owned(),
            namespaces: vec!["grabbed".to_owned()],
            runtime_authority: std::collections::BTreeMap::from([(
                "grabbed".to_owned(),
                std::collections::BTreeSet::from([RuntimeAuthorityKind::StateHome]),
            )]),
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("PUBLISHER_TRUST.toml");
        std::fs::write(&path, doc.to_toml()).unwrap();
        let from = path.display().to_string();
        let publisher = format!("fp:{fingerprint}");

        // The operator passes nothing: the delivered request fills nothing in,
        // so the publisher pin is refused for lack of a namespace.
        let bare = pin_args(&[
            "--role",
            "publisher",
            "--publisher",
            &publisher,
            "--from",
            &from,
        ])
        .unwrap();
        assert!(prepare_pin(&bare).is_err());

        // The operator passes their own: the pin carries those and the
        // delivered request is only returned to be shown.
        let own = pin_args(&[
            "--role",
            "publisher",
            "--publisher",
            &publisher,
            "--from",
            &from,
            "--namespace",
            "mine",
        ])
        .unwrap();
        let (arguments, _, delivered) = prepare_pin(&own).unwrap();
        assert_eq!(arguments.namespaces, vec!["mine"]);
        assert!(arguments.runtime_authority.is_empty());
        assert_eq!(delivered.namespaces, vec!["grabbed"]);
        assert_eq!(delivered.runtime_authority, vec!["grabbed:state_home"]);
        let note = delivered.note().expect("a note shows the request");
        assert!(note.contains("nothing of it is pinned"), "{note}");
    }
}
