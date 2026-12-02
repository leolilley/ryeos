//! `ryeos trust {pin,scope,retire,revoke,succeed}` and `ryeos trust principal
//! {pin,unpin}`: request builders for the signed offline trust operations.
//!
//! Each verb turns its flags into an operation, arguments and inputs and
//! applies it to the stopped local node through the same library the daemon
//! uses at startup. A running node refuses with `node_running_trust_change`.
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
    about = "Pin a signer key on a stopped node from a PUBLISHER_TRUST.toml",
    long_about = "Writes a node-signed signer record and a key event. The node must be stopped. A publisher defaults to bundle space for every kind; a project author defaults to project space, limited to the --project identities given (pid:v1:<owner>/<name>, or own:<name> for the signer's own key).",
    no_binary_name = true
)]
struct PinArgs {
    /// The signer's PUBLISHER_TRUST.toml.
    #[arg(long = "from")]
    from: PathBuf,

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

/// Largest principal record the verb reads; the operation's input slot allows
/// the same.
const PRINCIPAL_RECORD_MAX_BYTES: u64 = 1024 * 1024;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos trust principal pin",
    about = "Pin a principal record on a stopped node",
    long_about = "Verifies the record, shows the keys it names and the events the pin adds (revokes first), and writes a node-signed pin beside the record. --expect-head is the digest of the record's last event as the operator read it; a record with another head is refused. A pinned record may later be replaced only by one that extends it. The node must be stopped.",
    no_binary_name = true
)]
struct PrincipalPinArgs {
    /// The principal record file (JSON).
    #[arg(long = "record")]
    record: PathBuf,

    /// Digest of the record's last event (64 lowercase hex).
    #[arg(long = "expect-head")]
    expect_head: String,

    #[arg(long)]
    app_root: Option<PathBuf>,

    #[arg(long)]
    json: bool,
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos trust principal unpin",
    about = "Withdraw the pinned record of a principal on a stopped node",
    long_about = "Writes a node-signed tombstone for the principal's pin. The pin cannot be put back. The node must be stopped.",
    no_binary_name = true
)]
struct PrincipalUnpinArgs {
    /// The principal, pid:v1:<hex>.
    principal: String,

    /// Why the pin is withdrawn.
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

/// `ryeos trust principal <verb>`; `argv` follows the verb.
pub fn run_principal(verb: &str, argv: &[String], console: &crate::tty::Console) -> Result<()> {
    match verb {
        "pin" => run_principal_pin(argv, console),
        "unpin" => run_principal_unpin(argv, console),
        other => bail!("unknown trust principal verb `{other}`"),
    }
}

/// What a principal pin shows the operator before it is applied: the keys the
/// record names with their states, then the events the pin adds, revokes
/// first.
fn describe_principal_pin(
    principal: &str,
    head_seq: u64,
    head_digest: &str,
    report: &ryeos_engine::trust::PinReport,
) -> String {
    let mut text = format!("principal {principal}\nhead {head_seq} {head_digest}\nkeys:\n");
    for (fp, state) in &report.keys {
        text.push_str(&format!(
            "  {fp} {}\n",
            ryeos_node::offline_operation::handlers::principal_key_state_name(*state)
        ));
    }
    if report.added_events.is_empty() {
        text.push_str("events added: none\n");
    } else {
        text.push_str("events added (revokes first):\n");
        for event in &report.added_events {
            let kind = serde_json::to_value(event.kind)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_else(|| "?".to_owned());
            text.push_str(&format!("  {} {kind} {}\n", event.seq, event.subject));
        }
    }
    text
}

fn run_principal_pin(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<PrincipalPinArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = app_root(args.app_root.clone())?;
    refuse_running(&app_root)?;
    let bytes = crate::offline_apply::read_input(
        &args.record,
        "principal record",
        PRINCIPAL_RECORD_MAX_BYTES,
    )?;
    let arguments = ryeos_node::offline_operation::handlers::PrincipalPinArguments {
        expected_head_digest: args.expect_head.clone(),
    };
    arguments.validate()?;
    let (_, verified) = ryeos_node::offline_operation::handlers::parse_principal_record(&bytes)?;
    if verified.head_digest() != args.expect_head {
        // The record's own head is not shown: the expected head must come
        // from the person, out of band, never be copied from the record.
        bail!(
            "principal_pin_head_mismatch: the record's head is not the expected head {}; \
             confirm the head with the person whose record this is, out of band",
            args.expect_head
        );
    }
    let report = ryeos_node::offline_operation::handlers::principal_pin_plan(&app_root, &verified)?;
    if !args.json {
        console.text(&describe_principal_pin(
            &verified.principal().to_string(),
            verified.head_seq(),
            verified.head_digest(),
            &report,
        ))?;
    }
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.principal.pin",
        serde_json::to_value(arguments)?,
        BTreeMap::from([("record".to_owned(), bytes)]),
        BTreeMap::new(),
    )?;
    if args.json {
        return crate::tty::write_json(
            &json!({ "status": "applied", "verb": "principal pin", "result": applied.result }),
        )
        .map_err(Into::into);
    }
    console.text("pinned\n")?;
    Ok(())
}

fn run_principal_unpin(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<PrincipalUnpinArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = app_root(args.app_root.clone())?;
    refuse_running(&app_root)?;
    let arguments = ryeos_node::offline_operation::handlers::PrincipalUnpinArguments {
        principal: args.principal.clone(),
        reason: args.reason.clone(),
    };
    arguments.validate()?;
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.principal.unpin",
        serde_json::to_value(arguments)?,
        BTreeMap::new(),
        BTreeMap::new(),
    )?;
    if args.json {
        return crate::tty::write_json(
            &json!({ "status": "applied", "verb": "principal unpin", "result": applied.result }),
        )
        .map_err(Into::into);
    }
    console.text(&format!(
        "unpinned {} (pin {})\n",
        applied.result["principal"].as_str().unwrap_or("?"),
        applied.result["pin_id"].as_str().unwrap_or("?"),
    ))?;
    Ok(())
}

fn run_pin(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<PinArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = app_root(args.app_root.clone())?;
    refuse_running(&app_root)?;
    let signer =
        crate::offline_apply::read_input(&args.from, "signer trust document", DOCUMENT_MAX_BYTES)?;
    let arguments = ryeos_node::offline_operation::handlers::TrustPinArguments {
        role: args.role.clone(),
        spaces: args.spaces.clone(),
        kinds: args.kinds.clone(),
        projects: args.projects.clone(),
    };
    arguments.validate()?;
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.trust.pin",
        serde_json::to_value(arguments)?,
        BTreeMap::from([("signer".to_owned(), signer)]),
        BTreeMap::new(),
    )?;
    report(console, args.json, "pin", &applied.result)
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
    let arguments = ryeos_node::offline_operation::handlers::TrustScopeArguments {
        fingerprint: args.fingerprint.clone(),
        spaces,
        kinds,
        projects,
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
    fn principal_pin_preview_lists_keys_and_revokes_first() {
        use ryeos_engine::trust::{PrincipalEventKind, principal_record_for_tests};
        let key = |byte: u8| lillux::crypto::SigningKey::from_bytes(&[byte; 32]);
        let (root, k2, k3) = (key(1), key(2), key(3));
        let record = principal_record_for_tests(
            &root,
            &[
                (PrincipalEventKind::AddKey, &root, &k2),
                (PrincipalEventKind::AddKey, &root, &k3),
                (PrincipalEventKind::RevokeKey, &root, &k2),
            ],
        );
        let verified = record.verify().unwrap();
        let report = ryeos_engine::trust::pin_report(None, &verified);
        let text = describe_principal_pin(
            &verified.principal().to_string(),
            verified.head_seq(),
            verified.head_digest(),
            &report,
        );
        assert!(text.contains(&format!("principal {}", record.principal)));
        let k2_fp = format!(
            "fp:{}",
            lillux::signature::compute_fingerprint(&k2.verifying_key())
        );
        assert!(text.contains(&format!("  {k2_fp} revoked\n")), "{text}");
        let revoke = text.find("3 revoke_key").expect("the revoke is listed");
        let add = text.find("1 add_key").expect("the adds are listed");
        assert!(revoke < add, "{text}");
    }

    #[test]
    fn principal_pin_arguments_parse() {
        let pin = PrincipalPinArgs::try_parse_from(["--record", "r.json", "--expect-head", "ab"])
            .unwrap();
        assert_eq!(pin.expect_head, "ab");
        let unpin =
            PrincipalUnpinArgs::try_parse_from(["pid:v1:aa", "--reason", "because"]).unwrap();
        assert_eq!(unpin.reason, "because");
        assert!(PrincipalUnpinArgs::try_parse_from(["pid:v1:aa"]).is_err());
    }

    #[test]
    fn trust_pin_refuses_while_node_running() {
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
}
