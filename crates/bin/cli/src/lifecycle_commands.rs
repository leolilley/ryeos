//! Hardcoded CLI commands that run LOCALLY without dispatching to the daemon.
//!
//! Only lifecycle commands live here — the absolute minimum needed to manage
//! the local node before the daemon exists or is reachable:
//!
//!   - `ryeos init`   — bootstrap operator keys, trust store, and bundles
//!   - `ryeos setup`  — reopen optional provider and model setup
//!   - `ryeos start`  — bring the local node runtime online
//!   - `ryeos stop`   — gracefully stop the local node runtime
//!   - `ryeos node status` — show local node lifecycle status
//!   - `ryeos node doctor` — offline "why won't it start" checklist
//!   - `ryeos node offline-operation facts` — print the facts a signed offline-operation request is signed against
//!   - `ryeos node offline-operation sign` — sign a request against a node's facts, away from the node
//!   - `ryeos node offline-operation submit` — send a signed request to a running node's route
//!   - `ryeos node offline-operation list` — show what a node has queued, applied and refused
//!   - `ryeos node capacity reissue` — open the next native-capacity epoch on a stopped node
//!   - `ryeos node capacity repair-account` — re-derive a stopped node's torn native-capacity account from its sound redo anchor
//!   - `ryeos node capacity reanchor` — sign a stopped node's native-capacity account onto the filesystem its data moved to
//!   - `ryeos node reset execution-history` — explicit offline epoch retirement
//!   - `ryeos node reset execution-history-scratch` — clear stranded reset scratch
//!   - `ryeos node reset accounting-ledger` — remove an older-format accounting ledger and its anchor under a signed record
//!   - `ryeos node reset replay-indexes` — explicit clean-cut replay activation
//!   - `ryeos node reset bundle-events` — retire bundle-event heads written before the owner keyed them
//!   - `ryeos node reset external-content-bindings` — retire realization bindings
//!   - `ryeos node large-objects purge-quarantine` — discard large objects scrub quarantined
//!   - `ryeos node reset authorization` — retire grants and restore the operator
//!   - `ryeos node reset policy-generation` — explicit node-policy schema cut
//!   - `ryeos node policy-apply` — replace one member of the complete signed policy generation
//!   - `ryeos node host-access grant|revoke|list` — the operator's host-direct grants (a `host_access` policy apply)
//!   - `ryeos node bundle-set update` — install one exact remotely published bundle set
//!   - `ryeos node host setup` — one-time administrator-owned host association
//!   - `ryeos node host retire` — retire a stopped node's host service, or every orphaned one
//!   - `ryeos node external-execution compose` — compose and install a node-signed external placement binding on a stopped node
//!   - `ryeos node external-execution provision-credential` — provision the placement credential an installed binding names into the node vault
//!   - `ryeos node external-execution qualification-session-compose` — compose and install the node-signed qualification-only session binding on a stopped node
//!   - `ryeos node external-execution snapshot-compose` — compose and install a node-signed runtime snapshot production binding on a stopped node
//!   - `ryeos node external-execution snapshot-qualification-compose` — compose and install a node-signed snapshot qualification binding on a stopped node
//!   - `ryeos node external-execution recompose` — re-pin installed bindings to the installed bundles after a payload change on a stopped node
//!   - `ryeos node external-execution retire` — remove one installed binding signed under a retired schema from a stopped node
//!
//! One client composite is listed here for help but dispatched after the
//! verified node config loads, because it sequences daemon commands:
//!
//!   - `ryeos codex login device` — the Codex device-login ceremony (see `codex_device_login.rs`)
//!   - `ryeos external-content product publish` — produce, capture, admit and push one product (see `product_publish.rs`)
//!
//! `ryeos identity` is local as a bootstrap affordance: remote
//! operators need to copy their node public key before the daemon is running.
//!
//! The commands that change a stopped node (`allow-restart`, `capacity`,
//! `reset`, `policy-apply`, `external-execution compose` and its snapshot
//! forms) build a signed offline-operation request and apply it in process
//! through the library the daemon applies at startup; see `offline_apply.rs`.
//!
//! All other commands — including `sign`, `verify`, `fetch` — are
//! descriptor-driven and dispatched through the offline/dual path
//! (see `offline_dispatch.rs`) or forwarded to the daemon.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Parser;

use ryeos_node::{LifecycleController, LifecycleStatus, LocalLifecycleEnv, StopOptions};

use crate::error::CliError;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct ReportedLocalFailure(pub(crate) String);

/// The arguments did not parse for the lifecycle command.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct LifecycleUsage(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalCommandDescriptor {
    pub tokens: &'static [&'static str],
    pub summary: &'static str,
    pub category: &'static str,
}

const LOCAL_COMMANDS: &[LocalCommandDescriptor] = &[
    LocalCommandDescriptor {
        tokens: &["identity"],
        summary: "Print the local node public identity",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["init"],
        summary: "Initialize ryeos with an interactive first-contact ceremony",
        category: "lifecycle",
    },
    #[cfg(feature = "model-provider-setup")]
    LocalCommandDescriptor {
        tokens: &["setup"],
        summary: "Configure a verified model provider and default model",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["start"],
        summary: "Bring the local node runtime online",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["stop"],
        summary: "Gracefully stop the local node runtime",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "status"],
        summary: "Show local node lifecycle status",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "doctor"],
        summary: "Diagnose local node startup and config",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "authority-log", "check"],
        summary: "Check the node's authority log against this client's pinned head, and pin the new head",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "sign-edit"],
        summary: "Sign a node-space role file edited by hand on a stopped node, so the node takes it at its next start",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "offline-operation", "facts"],
        summary: "Print the node facts a signed offline-operation request is signed against; works with the daemon stopped; --remote reads a remote's through this node",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "offline-operation", "sign"],
        summary: "Sign an offline-operation request against a node's facts, without the node",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "offline-operation", "submit"],
        summary: "Send a signed offline-operation request to a running node's route, or through this node to a remote with --remote; --stop makes the node apply it at once",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "offline-operation", "list"],
        summary: "Show what a node has queued, applied and refused as offline operations",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "allow-restart"],
        summary: "Clear a node's restart inhibition after resolving why it stopped itself",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "upgrade"],
        summary: "Plan the upgrade of an existing node to newly installed binaries and bundles: read-only detectors, the ordered commands, and a plan digest",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "substrate-digest"],
        summary: "Print the identity digest (sha256:<hex>) of the native ryeosd and ryeos binaries in a directory; touches no node",
        category: "meta",
    },
    LocalCommandDescriptor {
        tokens: &["node", "capacity", "reissue"],
        summary: "Open the next native-capacity epoch on a stopped node, under the operator key",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "capacity", "repair-account"],
        summary: "Re-derive a stopped node's torn native-capacity account from its sound redo anchor, under the operator key",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "capacity", "reanchor"],
        summary: "Anchor a stopped node's native-capacity account at the filesystem its data moved to, under the operator key",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "external-execution", "compose"],
        summary: "Compose and sign a stopped node's external-execution binding from installed bundles",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "external-execution", "provision-credential"],
        summary: "Store the placement credential for an installed binding, read from stdin",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &[
            "node",
            "external-execution",
            "qualification-session-compose",
        ],
        summary: "Compose and sign a stopped node's qualification-only session placement binding",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "external-execution", "snapshot-compose"],
        summary: "Compose and sign a stopped node's runtime snapshot production binding",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &[
            "node",
            "external-execution",
            "snapshot-qualification-compose",
        ],
        summary: "Compose and sign a stopped node's runtime snapshot qualification binding",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "external-execution", "recompose"],
        summary: "Re-pin a stopped node's bindings to its installed bundles after a payload change",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "external-execution", "retire"],
        summary: "Remove a stopped node's binding that is signed under a retired schema",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "reset", "execution-history"],
        summary: "Retire the local execution-history epoch",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "reset", "execution-history-scratch"],
        summary: "Clear execution-history reset scratch the next reset cannot settle",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "reset", "authorization"],
        summary: "Discard grants and recreate the local operator authorization",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "authorization", "revoke"],
        summary: "Revoke an authorized-key grant on a stopped node, leaving a tombstone",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "authorization", "export-revocations"],
        summary: "Write a node-signed export of every revocation the node holds; runs on a live node",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "backup", "recovery-key", "create"],
        summary: "Create the operator-held key a credential backup is sealed to, outside the app root",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "backup", "create"],
        summary: "Write a signed backup of a stopped node's credentials, its private keys sealed to a recovery key",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "backup", "verify"],
        summary: "Verify a credential backup or revocation export offline, against a pinned node",
        category: "meta",
    },
    LocalCommandDescriptor {
        tokens: &["node", "reset", "accounting-ledger"],
        summary: "Remove an older-format accounting ledger and its anchor under a signed record",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "reset", "replay-indexes"],
        summary: "Discard predecessor graph/provider replay indexes",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "reset", "external-content-bindings"],
        summary: "Discard predecessor external-content bindings",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "reset", "bundle-events"],
        summary: "Retire bundle-event chains written before they were keyed by owner",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "large-objects", "purge-quarantine"],
        summary: "Discard the damaged large objects scrub quarantined",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "reset", "policy-generation"],
        summary: "Replace an obsolete node-policy generation",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "policy-apply"],
        summary: "Validate and install a node-owned policy",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "host-access", "grant"],
        summary: "Grant one exact host-authority tool host-direct execution",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "host-access", "revoke"],
        summary: "Remove one host_access grant",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "host-access", "list"],
        summary: "List host_access grants and whether they match a project",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "operator", "rotate"],
        summary: "Rotate the operator key on a stopped node: the old key is retired and the new key takes over its grant",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "authoring", "rotate"],
        summary: "Rotate the authoring key on a stopped node: the new key keeps the old key's scope",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "bundle-state", "export"],
        summary: "Write a node-signed archive of a bundle's state home from a stopped node",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "bundle-state", "import"],
        summary: "Install a verified bundle state archive into a stopped node",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "bundle-state", "remove"],
        summary: "Delete a bundle's state home, or one namespace, from a stopped node",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "bundle-staging", "apply"],
        summary: "Queue the signed request that activates a staged bundle at the node's next start",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "bundle-staging", "apply-plan"],
        summary: "Queue the signed request that activates the stages of a pull's plan, in order, at the node's next start",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["registry", "add"],
        summary: "Queue the signed request that pins a registry at the node's next start",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["registry", "remove"],
        summary: "Queue the signed request that unpins a registry at the node's next start",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["trust", "pin"],
        summary: "Pin a signer key from a PUBLISHER_TRUST.toml on a stopped node",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["trust", "scope"],
        summary: "Narrow or widen a pinned signer's scope on a stopped node",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["trust", "retire"],
        summary: "Retire a pinned signer on a stopped node; it still verifies existing items",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["trust", "revoke"],
        summary: "Revoke a pinned signer on a stopped node; it verifies nothing",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["trust", "succeed"],
        summary: "Replace a pinned signer by the key a signed succession statement names",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["trust", "succession-statement"],
        summary: "Write the statement that replaces a publisher key by a new one, signed by the old key you name by path; touches no node",
        category: "meta",
    },
    LocalCommandDescriptor {
        tokens: &["trust", "principal", "pin"],
        summary: "Pin a principal record on a stopped node, showing its keys and the events the pin adds",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["trust", "principal", "unpin"],
        summary: "Withdraw a principal's pinned record on a stopped node",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["bundle", "resign"],
        summary: "Re-sign every item of a bundle source tree under a replacement publisher key given by path; reads no node; writes the source and, beside it, a staging directory and .publisher-locks/",
        category: "meta",
    },
    LocalCommandDescriptor {
        tokens: &["bundle", "seal"],
        summary: "Sign a bundle source tree and an init profile with a throwaway publisher key that is destroyed when the command ends, and write its public trust document; reads no node",
        category: "meta",
    },
    LocalCommandDescriptor {
        tokens: &["project", "register"],
        summary: "Register a live checkout under its project name on a stopped node",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["project", "unregister"],
        summary: "Remove a checkout from its project registration on a stopped node",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "bundle-set", "update"],
        summary: "Install an exact published bundle set while the node is stopped",
        category: "maintenance",
    },
    LocalCommandDescriptor {
        tokens: &["node", "host", "setup"],
        summary: "Provision one administrator-owned local hosted-worker service",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["node", "host", "retire"],
        summary: "Retire a stopped node's host service, or every orphaned one",
        category: "lifecycle",
    },
    LocalCommandDescriptor {
        tokens: &["external-content", "product", "publish"],
        summary: "Produce a named product, capture and admit it, and push it when asked",
        category: "external-content",
    },
    LocalCommandDescriptor {
        tokens: &["codex", "login", "device"],
        summary: "Log a Codex credential profile in with a device code, end to end",
        category: "credentials",
    },
    LocalCommandDescriptor {
        tokens: &["help"],
        summary: "Open the compact TTY help screen",
        category: "meta",
    },
    LocalCommandDescriptor {
        tokens: &["help", "--all"],
        summary: "Print the exhaustive CLI reference",
        category: "meta",
    },
    LocalCommandDescriptor {
        tokens: &["commands"],
        summary: "Print the full verified command list",
        category: "meta",
    },
];

pub fn local_command_descriptors() -> &'static [LocalCommandDescriptor] {
    LOCAL_COMMANDS
}

/// Returns `Ok(true)` if the argv was handled by a lifecycle command, `Ok(false)`
/// if no lifecycle command matched.
///
/// Errors from a matched lifecycle command propagate as `CliError::Local`.
pub async fn try_dispatch(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<bool, CliError> {
    if argv.is_empty() {
        return Ok(false);
    }
    match (argv[0].as_str(), argv.get(1).map(String::as_str)) {
        ("identity", _) => {
            run_identity_command(&argv[1..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("init", _) => {
            run_init_command(&argv[1..], console)
                .await
                .map_err(map_local_err_with(
                    "fix the cause it names, then run `ryeos init` again",
                ))?;
            Ok(true)
        }
        #[cfg(feature = "model-provider-setup")]
        ("setup", _) => {
            run_setup_command(&argv[1..], console)
                .await
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("status")) => {
            run_status_command(&argv[2..], console)
                .await
                .map_err(map_local_err_with(APP_ROOT_FIX))?;
            Ok(true)
        }
        ("node", Some("doctor")) => {
            run_node_doctor_command(&argv[2..], console)
                .await
                .map_err(map_local_err_with(APP_ROOT_FIX))?;
            Ok(true)
        }
        ("node", Some("authority-log")) if argv.get(2).map(String::as_str) == Some("check") => {
            crate::authority_log_check::run(&argv[3..], console)
                .await
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("sign-edit")) => {
            crate::node_sign_edit::run(&argv[2..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("offline-operation")) if argv.get(2).map(String::as_str) == Some("facts") => {
            run_node_offline_operation_facts_command(&argv[3..], console)
                .await
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("offline-operation")) if argv.get(2).map(String::as_str) == Some("sign") => {
            crate::lifecycle_offline_operation::run_sign(&argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("offline-operation"))
            if argv.get(2).map(String::as_str) == Some("submit") =>
        {
            crate::lifecycle_offline_operation::run_submit(&argv[3..], console)
                .await
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("offline-operation")) if argv.get(2).map(String::as_str) == Some("list") => {
            crate::lifecycle_offline_operation::run_list(&argv[3..], console)
                .await
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("allow-restart")) => {
            run_node_allow_restart_command(&argv[2..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("upgrade")) => {
            crate::node_upgrade::run_node_upgrade_command(&argv[2..], console)
                .await
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("substrate-digest")) => {
            run_node_substrate_digest_command(&argv[2..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("capacity")) if argv.get(2).map(String::as_str) == Some("reissue") => {
            run_node_capacity_reissue_command(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("capacity")) if argv.get(2).map(String::as_str) == Some("repair-account") => {
            run_node_capacity_repair_account_command(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("capacity")) if argv.get(2).map(String::as_str) == Some("reanchor") => {
            run_node_capacity_reanchor_command(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("external-execution"))
            if argv.get(2).map(String::as_str) == Some("compose") =>
        {
            crate::lifecycle_external_compose::run_external_compose(&argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("external-execution"))
            if argv.get(2).map(String::as_str) == Some("provision-credential") =>
        {
            crate::lifecycle_external_credential::run_external_provision_credential(
                &argv[3..],
                console,
            )
            .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("external-execution"))
            if argv.get(2).map(String::as_str) == Some("qualification-session-compose") =>
        {
            crate::lifecycle_external_qualification_compose::run_qualification_session_compose(
                &argv[3..],
                console,
            )
            .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("external-execution"))
            if argv.get(2).map(String::as_str) == Some("snapshot-compose") =>
        {
            crate::lifecycle_external_snapshot_compose::run_snapshot_compose(&argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("external-execution"))
            if argv.get(2).map(String::as_str) == Some("snapshot-qualification-compose") =>
        {
            crate::lifecycle_external_snapshot_compose::run_snapshot_qualification_compose(
                &argv[3..],
                console,
            )
            .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("external-execution"))
            if argv.get(2).map(String::as_str) == Some("recompose") =>
        {
            crate::lifecycle_external_recompose::run_recompose(&argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("external-execution"))
            if argv.get(2).map(String::as_str) == Some("retire") =>
        {
            crate::lifecycle_external_retire::run_retire(&argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("reset")) if argv.get(2).map(String::as_str) == Some("execution-history") => {
            run_execution_history_reset_command(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("reset"))
            if argv.get(2).map(String::as_str) == Some("execution-history-scratch") =>
        {
            run_execution_history_scratch_command(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("reset")) if argv.get(2).map(String::as_str) == Some("authorization") => {
            run_node_auth_reset_command(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("authorization")) if argv.get(2).map(String::as_str) == Some("revoke") => {
            run_node_auth_revoke_command(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("reset")) if argv.get(2).map(String::as_str) == Some("accounting-ledger") => {
            run_node_accounting_ledger_reset_command(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("reset")) if argv.get(2).map(String::as_str) == Some("replay-indexes") => {
            run_node_replay_reset_command(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("reset"))
            if argv.get(2).map(String::as_str) == Some("external-content-bindings") =>
        {
            run_node_external_content_reset_command(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("reset")) if argv.get(2).map(String::as_str) == Some("bundle-events") => {
            run_node_bundle_event_reset_command(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("large-objects"))
            if argv.get(2).map(String::as_str) == Some("purge-quarantine") =>
        {
            run_node_large_object_quarantine_purge_command(&argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("reset")) if argv.get(2).map(String::as_str) == Some("policy-generation") => {
            run_node_policy_generation_reset_command(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("bundle-state"))
            if matches!(
                argv.get(2).map(String::as_str),
                Some("export" | "import" | "remove")
            ) =>
        {
            crate::lifecycle_bundle_state::run(argv[2].as_str(), &argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("bundle-release"))
            if argv.get(2).map(String::as_str) == Some("abandon-record") =>
        {
            crate::lifecycle_release_records::run_abandon(&argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("bundle-staging")) if argv.get(2).map(String::as_str) == Some("apply") => {
            crate::lifecycle_bundle_staging::run_apply(&argv[3..], console)
                .await
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("bundle-staging"))
            if argv.get(2).map(String::as_str) == Some("apply-plan") =>
        {
            crate::lifecycle_bundle_staging::run_apply_plan(&argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("registry", Some(verb @ ("add" | "remove"))) => {
            crate::lifecycle_registry::run(verb, &argv[2..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("trust", Some("principal"))
            if matches!(argv.get(2).map(String::as_str), Some("pin" | "unpin")) =>
        {
            crate::lifecycle_trust::run_principal(argv[2].as_str(), &argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        (
            "trust",
            Some(
                verb @ ("pin" | "scope" | "retire" | "revoke" | "succeed" | "succession-statement"),
            ),
        ) => {
            crate::lifecycle_trust::run(verb, &argv[2..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("bundle", Some("resign")) => {
            crate::lifecycle_bundle_resign::run(&argv[2..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("bundle", Some("seal")) => {
            crate::lifecycle_bundle_seal::run(&argv[2..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("project", Some(verb @ ("register" | "unregister"))) => {
            crate::lifecycle_project::run(verb, &argv[2..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("backup"))
            if argv.get(2).map(String::as_str) == Some("recovery-key")
                && argv.get(3).map(String::as_str) == Some("create") =>
        {
            crate::lifecycle_credential_backup::run_recovery_key(&argv[4..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("backup")) if argv.get(2).map(String::as_str) == Some("create") => {
            crate::lifecycle_credential_backup::run_create(&argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("backup")) if argv.get(2).map(String::as_str) == Some("verify") => {
            crate::lifecycle_credential_backup::run_verify(&argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("authorization"))
            if argv.get(2).map(String::as_str) == Some("export-revocations") =>
        {
            crate::lifecycle_credential_backup::run_export_revocations(&argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("operator")) if argv.get(2).map(String::as_str) == Some("rotate") => {
            crate::lifecycle_key_rotation::run_operator(&argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("authoring")) if argv.get(2).map(String::as_str) == Some("rotate") => {
            crate::lifecycle_key_rotation::run_authoring(&argv[3..], console)
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("policy-apply")) => {
            run_node_policy_apply_command(&argv[2..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("host-access")) if argv.get(2).map(String::as_str) == Some("grant") => {
            crate::lifecycle_host_access::run_grant(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("host-access")) if argv.get(2).map(String::as_str) == Some("revoke") => {
            crate::lifecycle_host_access::run_revoke(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("host-access")) if argv.get(2).map(String::as_str) == Some("list") => {
            crate::lifecycle_host_access::run_list(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("bundle-set")) if argv.get(2).map(String::as_str) == Some("update") => {
            crate::bundle_set_update::run(&argv[3..], console)
                .await
                .map_err(map_local_err)?;
            Ok(true)
        }
        ("node", Some("host")) if argv.get(2).map(String::as_str) == Some("setup") => {
            run_node_host_setup_command(&argv[3..], console).map_err(map_local_err_with(
                "fix the cause it names, then run `ryeos node host setup --confirm` again",
            ))?;
            Ok(true)
        }
        ("node", Some("host")) if argv.get(2).map(String::as_str) == Some("retire") => {
            run_node_host_retire_command(&argv[3..], console).map_err(map_local_err)?;
            Ok(true)
        }
        ("start", _) => {
            run_start_command(&argv[1..], console)
                .await
                .map_err(map_local_err_with(
                    "run `ryeos node doctor` for the cause, then `ryeos start`",
                ))?;
            Ok(true)
        }
        ("stop", _) => {
            run_stop_command(&argv[1..], console)
                .await
                .map_err(map_local_err_with(
                    "run `ryeos node status`; if the node is still running, retry `ryeos stop`",
                ))?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node host setup",
    about = "Provision one explicit administrator-owned hosted-worker service",
    long_about = "Creates the supported local host association for this existing node and account. It records the selected account, durable app-root identity, installed daemon image and Lillux process-scope delegation in administrator-owned host configuration, then leaves the service down. With the five --publisher-* flags it also declares the node's constrained bundle publisher, checked first as this account against the applied bundle_publication section, and installs it as a second supervised service beside the node, both or neither. It never reads worker input or node policy as root. This is a one-time host operation; normal ryeos start/stop/status remain unprivileged afterwards.",
    no_binary_name = true
)]
struct NodeHostSetupArgs {
    /// Existing app root (defaults to the normal local node).
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Persist this node's TCP endpoint before installing supervision.
    #[arg(long)]
    bind: Option<SocketAddr>,

    /// Persist this node's local lifecycle endpoint before supervision.
    #[arg(long)]
    uds_path: Option<PathBuf>,

    /// Required acknowledgement that this installs a root-owned service
    /// association for the current account and node.
    #[arg(long)]
    confirm: bool,
    /// Finite enclosing memory ceiling for the node and its worker scopes,
    /// in bytes or with a unit (`8GiB`, `512 MiB`, `2GB`).
    #[arg(long, value_parser = parse_byte_size)]
    node_memory_bytes: u64,

    /// Finite enclosing task ceiling for the node and its worker scopes.
    #[arg(long)]
    node_processes: u32,

    /// Memory kept for the daemon inside the node's memory ceiling, in bytes
    /// or with a unit. No job is given more than the ceiling less this.
    #[arg(long, value_parser = parse_byte_size)]
    controller_reserve_bytes: u64,

    /// The daemon's oom_score_adj, -999 to -1, set while its start is still
    /// privileged. Jobs start above it and can lower themselves no further
    /// than it. The install recipes use -500.
    #[arg(long, allow_hyphen_values = true)]
    controller_oom_score_adj: i16,

    /// The publisher's signing key: owned by the node's account, mode 0600.
    /// The five publisher flags come together or not at all; with them, the
    /// `ryeos-bundle-publisher` beside this installation's binaries runs as a
    /// second supervised service. Its program is never named by a flag.
    #[arg(long, requires = "publisher_bearer_file")]
    publisher_key: Option<PathBuf>,

    /// The bearer the daemon shares with the publisher: owned by the node's
    /// account, mode 0600.
    #[arg(long, requires = "publisher_policy")]
    publisher_bearer_file: Option<PathBuf>,

    /// The prepared standalone publisher policy for the `official` catalog.
    #[arg(long, requires = "publisher_bundle_release_root")]
    publisher_policy: Option<PathBuf>,

    /// Installed bundle-release bundle root the publisher reads.
    #[arg(long, requires = "publisher_bind")]
    publisher_bundle_release_root: Option<PathBuf>,

    /// Loopback address the publisher listens on.
    #[arg(long, requires = "publisher_key")]
    publisher_bind: Option<SocketAddr>,
}

/// The publisher declared by the five publisher flags, when given.
fn declared_bundle_publisher(
    args: &NodeHostSetupArgs,
) -> Result<Option<ryeos_node::supervision::BundlePublisherDeclaration>> {
    let (
        Some(key_file),
        Some(bearer_file),
        Some(policy_file),
        Some(bundle_release_root),
        Some(bind),
    ) = (
        &args.publisher_key,
        &args.publisher_bearer_file,
        &args.publisher_policy,
        &args.publisher_bundle_release_root,
        args.publisher_bind,
    )
    else {
        anyhow::ensure!(
            args.publisher_key.is_none()
                && args.publisher_bearer_file.is_none()
                && args.publisher_policy.is_none()
                && args.publisher_bundle_release_root.is_none()
                && args.publisher_bind.is_none(),
            "the publisher flags must be given all together or not at all"
        );
        return Ok(None);
    };
    let declaration = ryeos_node::supervision::BundlePublisherDeclaration {
        key_file: key_file.clone(),
        bearer_file: bearer_file.clone(),
        policy_file: policy_file.clone(),
        bundle_release_root: bundle_release_root.clone(),
        bind,
    };
    declaration.validate()?;
    Ok(Some(declaration))
}

/// Unprivileged checks of a declared publisher before elevating: every path
/// outside every registered project, the bearer a node-owned 0600 secret, and
/// the key, executable and prepared policy matching the applied
/// `bundle_publication` section's `official` catalog.
fn verify_bundle_publisher_before_setup(
    app_root: &Path,
    declaration: &ryeos_node::supervision::BundlePublisherDeclaration,
) -> Result<()> {
    let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)
        .map_err(anyhow::Error::new)
        .context("load the node key to read project registrations")?;
    let project_roots: Vec<PathBuf> =
        ryeos_node::project_registry::load_registrations(app_root, &node_key)?
            .into_iter()
            .flat_map(|loaded| loaded.registration.paths)
            .collect();
    require_publisher_paths_outside_projects(declaration, &project_roots)?;
    ryeos_app::bundle_publication::standalone_publisher::open_private_secret_file(
        &declaration.bearer_file,
        "publisher bearer file",
    )?;
    let snapshot = crate::node_descriptors::load_verified_policy_snapshot(app_root)?;
    let section = snapshot
        .require::<ryeos_node_runtime::node_policy::sections::bundle_publication::BundlePublicationPolicy>()?;
    let executable = ryeos_node::supervision::open_own_sibling_bundle_publisher()?;
    ryeos_app::bundle_publication::standalone_publisher::verify_declared_publisher(
        section,
        &executable,
        &declaration.key_file,
        &declaration.policy_file,
    )
    .context("the declared publisher does not match the applied bundle_publication section")
}

/// No declared publisher path may lie inside a registered project checkout.
fn require_publisher_paths_outside_projects(
    declaration: &ryeos_node::supervision::BundlePublisherDeclaration,
    project_roots: &[PathBuf],
) -> Result<()> {
    for (what, path) in declaration.paths() {
        if let Some(root) = project_roots.iter().find(|root| path.starts_with(root)) {
            anyhow::bail!(
                "{what} {} lies inside the registered project checkout {}",
                path.display(),
                root.display()
            );
        }
    }
    Ok(())
}

/// The administrator daemon arguments for host setup. A declared publisher is
/// one compact canonical JSON argument, always last.
fn host_provision_arguments(
    app_root: &Path,
    account: &lillux::ControllerAccount,
    node_resources: &lillux::NodeHostResources,
    bundle_publisher: Option<&ryeos_node::supervision::BundlePublisherDeclaration>,
) -> Result<Vec<std::ffi::OsString>> {
    let mut arguments: Vec<std::ffi::OsString> = vec![
        "host-provision".into(),
        "--app-root".into(),
        app_root.as_os_str().to_owned(),
        "--controller-account-json".into(),
        serde_json::to_string(account)?.into(),
        "--node-resources-json".into(),
        node_resources.to_json().map_err(anyhow::Error::msg)?.into(),
    ];
    if let Some(declaration) = bundle_publisher {
        arguments.push("--bundle-publisher-json".into());
        arguments.push(lillux::canonical_json(&serde_json::to_value(declaration)?)?.into());
    }
    Ok(arguments)
}

/// A byte count written as a whole number of bytes, or a whole number with a
/// unit: binary `KiB`, `MiB`, `GiB`, `TiB` or decimal `KB`, `MB`, `GB`, `TB`
/// (`B` for bytes). Case-sensitive, one optional space, no fractions, and a
/// value that overflows 64 bits is refused.
pub(crate) fn parse_byte_size(text: &str) -> std::result::Result<u64, String> {
    let trimmed = text.trim();
    let split = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let (digits, unit) = trimmed.split_at(split);
    if digits.is_empty() {
        return Err(format!(
            "`{text}` is not a byte size; write bytes or a whole number with a unit, for example 8GiB"
        ));
    }
    let number: u64 = digits
        .parse()
        .map_err(|_| format!("`{text}` is too large for a byte size"))?;
    let multiplier: u64 = match unit.strip_prefix(' ').unwrap_or(unit) {
        "" | "B" => 1,
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        "TiB" => 1 << 40,
        "KB" => 1_000,
        "MB" => 1_000_000,
        "GB" => 1_000_000_000,
        "TB" => 1_000_000_000_000,
        other => {
            return Err(format!(
                "`{text}` has unknown unit `{other}`; use B, KiB, MiB, GiB, TiB, KB, MB, GB or TB"
            ));
        }
    };
    number
        .checked_mul(multiplier)
        .ok_or_else(|| format!("`{text}` is too large for a byte size"))
}

fn run_node_host_setup_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeHostSetupArgs>(argv, console)? else {
        return Ok(());
    };
    if !args.confirm {
        anyhow::bail!("host setup requires --confirm");
    }
    let init = lillux::host_floor::init_system();
    if !init.has_host_service_adapter() {
        return Err(host_service_init_unsupported(init));
    }
    let node_resources = lillux::NodeHostResources {
        maximum_memory_bytes: args.node_memory_bytes,
        maximum_processes: args.node_processes,
        controller_reserve_bytes: args.controller_reserve_bytes,
        controller_oom_score_adj: args.controller_oom_score_adj,
    };
    node_resources
        .validate()
        .map_err(|refusal| anyhow::anyhow!("{}: {refusal}", refusal.code()))?;
    let bundle_publisher = declared_bundle_publisher(&args)?;
    let next = next_after_host_setup(args.app_root.as_deref());
    let existing = ryeos_node::NodeConfig::load_local(args.app_root)?;
    ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(&existing.app_root)?;
    ryeos_node::require_initialized(&existing.app_root)?;
    if let Some(declaration) = &bundle_publisher {
        verify_bundle_publisher_before_setup(&existing.app_root, declaration)?;
    }
    let config = ryeos_node::supervision::configure_host_endpoints(
        &existing.app_root,
        args.bind,
        args.uds_path,
    )?;
    let account = lillux::ControllerAccount::current().map_err(anyhow::Error::msg)?;
    let daemon = installed_daemon()?;
    let arguments = host_provision_arguments(
        &config.app_root,
        &account,
        &node_resources,
        bundle_publisher.as_ref(),
    )?;
    lillux::run_as_administrator(&daemon, &arguments)
        .with_context(|| format!("run administrator host setup through {}", daemon.display()))?;
    console.text(&next)?;
    Ok(())
}

/// The daemon installed beside this CLI: host maintenance runs exactly it.
fn installed_daemon() -> Result<PathBuf> {
    Ok(std::env::current_exe()
        .context("locate installed ryeos CLI")?
        .parent()
        .context("installed ryeos CLI has no binary directory")?
        .join("ryeosd"))
}

/// The bundle tree an install wrote beside a binary: `<prefix>/share/ryeos`
/// for a binary at `<prefix>/bin/<name>`.
fn bundle_source_beside(binary: &Path) -> Result<PathBuf> {
    let bin_dir = binary
        .parent()
        .with_context(|| format!("binary {} has no directory", binary.display()))?;
    if bin_dir.file_name().and_then(|name| name.to_str()) != Some("bin") {
        anyhow::bail!(
            "the running ryeos binary {} is not in a `<prefix>/bin` directory, so it has no bundle tree beside it; pass --source",
            binary.display()
        );
    }
    let prefix = bin_dir
        .parent()
        .with_context(|| format!("binary directory {} has no prefix", bin_dir.display()))?;
    Ok(prefix.join("share").join("ryeos"))
}

/// The explicit `--source`, or the bundle tree beside the running binary.
/// A default that does not exist is refused here, naming the path and the flag.
pub(crate) fn resolve_bundle_source(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(source) = explicit {
        return Ok(source);
    }
    let binary = std::env::current_exe().context("locate the running ryeos binary")?;
    let source = bundle_source_beside(&binary)?;
    if !source.is_dir() {
        anyhow::bail!(
            "no bundle tree at {} (beside the running binary {}); pass --source",
            source.display(),
            binary.display()
        );
    }
    Ok(source)
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node host retire",
    about = "Retire an administrator-owned host service",
    long_about = "Removes the native host service that `ryeos node host setup` provisioned: the service is brought down, deactivated, and its service definition and logs are removed. With --app-root (or the default node), the node must be stopped; nothing is written in its app root, and the node can still run unsupervised. With --orphaned, every ryeos node service whose recorded app root no longer exists is listed and retired; a service whose app root exists is never touched by the sweep. Runs the installed ryeosd as administrator, like host setup.",
    no_binary_name = true
)]
struct NodeHostRetireArgs {
    /// App root whose host service to retire (defaults to the normal local node).
    #[arg(long, conflicts_with = "orphaned")]
    app_root: Option<PathBuf>,

    /// Retire every ryeos node service whose recorded app root no longer exists.
    #[arg(long)]
    orphaned: bool,

    /// Required acknowledgement that this removes a root-owned service
    /// association.
    #[arg(long)]
    confirm: bool,
}

/// The administrator daemon arguments for one retirement request.
fn host_retire_arguments(args: &NodeHostRetireArgs) -> Result<Vec<std::ffi::OsString>> {
    if !args.confirm {
        anyhow::bail!("host retire requires --confirm");
    }
    if args.orphaned {
        return Ok(vec!["host-retire".into(), "--orphaned".into()]);
    }
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(&app_root)?;
    Ok(vec![
        "host-retire".into(),
        "--app-root".into(),
        app_root.into_os_string(),
    ])
}

fn run_node_host_retire_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeHostRetireArgs>(argv, console)? else {
        return Ok(());
    };
    let arguments = host_retire_arguments(&args)?;
    if args.orphaned {
        // The listing is unprivileged; the administrator re-checks every root
        // before it retires anything.
        let orphans = ryeos_node::supervision::orphaned_host_services()?.context(
            "this host has no native service directory readable without root; nothing to list",
        )?;
        if orphans.is_empty() {
            console.text("no orphaned host services")?;
            return Ok(());
        }
        for service in &orphans {
            console.text(&format!(
                "orphaned host service {} (app root gone: {})",
                service.name,
                service
                    .app_root
                    .as_deref()
                    .map(|root| root.display().to_string())
                    .unwrap_or_default()
            ))?;
        }
    }
    let daemon = installed_daemon()?;
    lillux::run_as_administrator(&daemon, &arguments)
        .with_context(|| format!("run administrator host retire through {}", daemon.display()))?;
    Ok(())
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node reset policy-generation",
    about = "Replace an obsolete node-policy generation from the image seed",
    long_about = "Explicitly replace one complete stopped-node policy generation that the current registry can no longer decode. The image seed (--source) is measured, and the publisher-signed init profile inside it selects the prospective exact bundle inventory; bundle installation and policy publication occur in the same locked init transaction, under a signed offline-operation request that pins the seed's digest. Node identity, credentials, execution history, project heads, and other state are preserved.",
    no_binary_name = true
)]
struct NodePolicyGenerationResetArgs {
    /// Image seed root containing the bundles and `.ryeos/node/init/profiles/`.
    /// It is measured; the request pins its digest. Defaults to the bundle
    /// tree beside the running binary (`<prefix>/share/ryeos`).
    #[arg(long)]
    source: Option<PathBuf>,

    /// Exact publisher-signed profile to install (for example `standard`).
    #[arg(long)]
    node_profile: String,

    /// Host class the node was initialized under; the replacement profile
    /// must declare it. A node's host class does not change.
    #[arg(long)]
    host_class: String,

    /// Additional publisher trust doc(s) needed to verify the replacement
    /// profile and selected source bundles. Each must lie inside `--source`:
    /// the seed digest is what vouches for it.
    #[arg(long = "trust-file", action = clap::ArgAction::Append)]
    trust_files: Vec<PathBuf>,

    /// Digest (`sha256:<hex>`) of the substrate image the seed belongs to.
    /// Defaults to the image the node recorded when it was initialized.
    #[arg(long)]
    substrate_image_digest: Option<String>,

    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Keep this section's installed policy (repeatable). Needed only for a
    /// node whose generation predates the operator record, or to keep a
    /// section the record does not name; recorded operator sections carry
    /// forward on their own.
    #[arg(long = "keep-section", action = clap::ArgAction::Append)]
    keep_sections: Vec<String>,

    /// Take this section from the new profile even if an operator applied it
    /// (repeatable).
    #[arg(long = "reset-section", action = clap::ArgAction::Append)]
    reset_sections: Vec<String>,

    /// Installed binding (`<section>/<id>`) the bundle replacement may leave
    /// pinning an artifact it removes (repeatable). A replacement that
    /// strands a binding is refused unless each one is named here, and naming
    /// one it does not strand is refused too. The binding stays installed and
    /// `ryeos node doctor` fails it until it is recomposed.
    #[arg(long = "invalidate-binding", action = clap::ArgAction::Append, value_parser = parse_binding_ref)]
    invalidate_bindings: Vec<ryeos_app::node_config::coherence::BindingRef>,

    /// Required acknowledgement that the node's policy generation is
    /// replaced: profile sections are taken from the seed, operator-applied
    /// sections carry forward unless reset.
    #[arg(long)]
    confirm: bool,

    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

impl NodePolicyGenerationResetArgs {
    fn validate(&self) -> Result<()> {
        if !self.confirm {
            anyhow::bail!("replacing the complete node-policy generation requires --confirm");
        }
        ryeos_node_runtime::node_policy::generation::validate_init_profile_name(&self.node_profile)
            .context("validate node init profile name")?;
        if !ryeos_engine::isolation::valid_host_class_name(&self.host_class) {
            anyhow::bail!("host class `{}` is not a canonical name", self.host_class);
        }
        Ok(())
    }

    /// Each trust document as a path inside the seed.
    fn trust_documents(&self, source: &Path) -> Result<Vec<String>> {
        self.trust_files
            .iter()
            .map(|file| {
                file.strip_prefix(source)
                    .map(|relative| relative.to_string_lossy().into_owned())
                    .map_err(|_| {
                        anyhow::anyhow!(
                            "trust file {} is outside the image seed {}; the seed digest cannot vouch for it",
                            file.display(),
                            source.display()
                        )
                    })
            })
            .collect()
    }
}

/// Apply the image-seed reset signed by `signer`. The node judges the signer
/// and the request first; only then are the sections the reset takes from the
/// profile recorded, and only then is the reset applied. A refused reset
/// writes nothing. A stop between the record and the apply leaves a record
/// that clears itself, because the generation the reset did not replace still
/// holds the section; a stop after the apply loses nothing.
fn apply_image_seed_reset(
    app_root: &Path,
    host: &crate::offline_apply::CliHost,
    signer: &lillux::crypto::Ed25519SigningKey,
    arguments: serde_json::Value,
    policy_generation: String,
    not_reapplied: Vec<ryeos_node::unreapplied_sections::NotReappliedSection>,
) -> Result<ryeos_node::offline_operation::LocalApplied> {
    ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(app_root)?;
    let mut not_reapplied = Some(not_reapplied);
    host.apply_signed_judged(
        app_root,
        signer,
        "node.reset.policy-generation",
        arguments,
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::from([("policy_generation".to_owned(), policy_generation)]),
        &mut |state_lock| {
            let entries = not_reapplied.take().unwrap_or_default();
            crate::node_upgrade::write_not_reapplied_locked(app_root, state_lock, entries)
                .context("record the operator sections this reset takes from the profile")
        },
    )
}

fn run_node_policy_generation_reset_command(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodePolicyGenerationResetArgs>(argv, console)? else {
        return Ok(());
    };
    args.validate()?;
    let source = resolve_bundle_source(args.source.clone())?;
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    let trust_documents = args.trust_documents(&source)?;
    let seed_digest = ryeos_node::offline_operation::seed::seed_tree_digest(&source)
        .context("measure the image seed")?;
    let substrate_image_digest = match &args.substrate_image_digest {
        Some(digest) => digest.clone(),
        None => ryeos_node::load_substrate_identity_for_policy_reset(&app_root)
            .context("read the substrate image the node was initialized under; pass --substrate-image-digest")?
            .image_digest,
    };
    let policy_carry = policy_carry_choices(&args.keep_sections, &args.reset_sections);
    let arguments = serde_json::to_value(
        ryeos_node::offline_operation::handlers::PolicyReplaceArguments {
            seed_digest,
            node_profile: args.node_profile.clone(),
            host_class: args.host_class.clone(),
            substrate_image_digest: substrate_image_digest.clone(),
            trust_documents,
            policy_carry: policy_carry.clone(),
            invalidate_bindings: args.invalidate_bindings.clone(),
        },
    )?;
    // The request pins the generation the seed will install; the operation
    // recomputes it and refuses before any change if it differs.
    let policy_generation = ryeos_node::prospective_replacement_policy_digest(
        &app_root,
        &source,
        &args.node_profile,
        &args.host_class,
        &args.trust_files,
        &policy_carry,
    )
    .context("compute the policy generation the image seed would install")?;
    // The operator sections this reset takes from the profile are read from
    // the generation it replaces now, and recorded once the node has judged
    // the reset and before it applies it, so the doctor row names them until
    // they are re-applied or the shipped value is accepted.
    let not_reapplied = crate::node_upgrade::not_reapplied_for_reset(
        &app_root,
        &source,
        &args.node_profile,
        &args.host_class,
        &args.keep_sections,
        &args.reset_sections,
    )
    .context("read the operator sections this reset takes from the profile")?;
    let host = crate::offline_apply::CliHost::new()
        .with_image_seed(source.clone(), substrate_image_digest);
    let key_path = crate::transport::signing::client_signing_key_path(&app_root)?;
    let signer = lillux::crypto::load_signing_key(&key_path)
        .with_context(|| format!("load the signing key {}", key_path.display()))?;
    let applied = apply_image_seed_reset(
        &app_root,
        &host,
        &signer,
        arguments,
        policy_generation,
        not_reapplied,
    )?;

    if args.json {
        crate::tty::write_json(&serde_json::json!({
            "status": "replaced",
            "node_profile": args.node_profile,
            "host_class": args.host_class,
            "app_root": app_root,
            "node_fingerprint": applied.result["node_fingerprint"],
            "bundles": applied.result["bundles"],
            "invalidated_bindings": applied.result["invalidated_bindings"],
            "receipt": applied.receipt.digest()?,
        }))?;
    } else {
        console.text(&format!(
            "Node policy generation and exact bundle inventory replaced from trusted profile `{}`: {}\n",
            args.node_profile,
            app_root.display()
        ))?;
    }
    Ok(())
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node policy-apply",
    about = "Validate and atomically install an operator-authored node policy",
    long_about = "Validate a stopped-node policy through its registered node-policy compiler, replace that member in the complete generation, then node-sign and atomically publish the full generation. Bundle registrations, routes, and commands are separate node configuration and remain inaccessible. With --accept-shipped <section> (repeatable, no source) the command instead accepts the shipped profile's current value for a section that `ryeos node upgrade` reset from your own value: the node signs a record of the digest accepted, and `ryeos node doctor` stops listing the section until the shipped value changes. A section the upgrade did not reset is refused with policy_section_not_pending_acceptance.",
    no_binary_name = true
)]
struct NodePolicyApplyArgs {
    /// Registered node-policy section (for example external_content).
    #[arg(required_unless_present = "accept_shipped")]
    section: Option<String>,

    /// Unsigned YAML policy source outside the live node-policy namespace.
    #[arg(required_unless_present = "accept_shipped")]
    source: Option<PathBuf>,

    /// Accept the shipped profile's current value for this section, which an
    /// upgrade reset from your own (repeatable). Installs no policy.
    #[arg(
        long = "accept-shipped",
        action = clap::ArgAction::Append,
        value_name = "SECTION",
        conflicts_with_all = ["section", "source"]
    )]
    accept_shipped: Vec<String>,

    /// Bundle tree whose shipped profile `--accept-shipped` reads. Defaults
    /// to the bundle tree beside the running binary.
    #[arg(long = "source", requires = "accept_shipped")]
    bundle_source: Option<PathBuf>,

    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

/// Largest policy source the command reads; the operation's input slot
/// allows the same.
const POLICY_SOURCE_MAX_BYTES: u64 = 256 * 1024;

fn run_node_policy_apply_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodePolicyApplyArgs>(argv, console)? else {
        return Ok(());
    };
    if !args.accept_shipped.is_empty() {
        return run_node_policy_accept_shipped(&args, console);
    }
    let (Some(section), Some(source)) = (args.section.clone(), args.source.clone()) else {
        anyhow::bail!("policy-apply needs a section and a policy source");
    };
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    // Refused up front, before the source is read or the prospective
    // generation is computed, while another process applies an upgrade.
    ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(&app_root)?;
    let policy =
        crate::offline_apply::read_input(&source, "policy source", POLICY_SOURCE_MAX_BYTES)
            .map_err(|error| {
                anyhow::Error::new(
                    crate::error::CodedRefusal::new(
                        "policy_source_unreadable",
                        format!("{error:#}"),
                        "check that the policy source names a readable file, then retry",
                        None,
                    )
                    .expect("a fixed snake_case code"),
                )
            })?;
    // The request pins the generation it will publish. Computing it writes
    // nothing; the operation recomputes and refuses before any change if the
    // node's policy moved in between.
    let policy_generation =
        ryeos_node::offline_operation::handlers::prospective_policy_apply_digest(
            &app_root, &section, &policy,
        )?;
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.policy-apply",
        serde_json::to_value(
            ryeos_node::offline_operation::handlers::PolicyApplyArguments {
                section: section.clone(),
            },
        )?,
        std::collections::BTreeMap::from([("policy".to_owned(), policy)]),
        std::collections::BTreeMap::from([("policy_generation".to_owned(), policy_generation)]),
    )?;
    let installed = ryeos_node_runtime::node_policy::generation::policy_directory(&app_root)
        .join(format!("{section}.yaml"));

    // Applying `native_capacity` also amends the capacity issuance to the
    // new policy; the operation reports that amendment beside the install.
    let capacity_amendment = applied
        .result
        .get("capacity_amendment")
        .filter(|value| !value.is_null())
        .cloned();
    if args.json {
        crate::tty::write_json(&serde_json::json!({
            "status": "installed",
            "section": section,
            "path": installed,
            "signer_fingerprint": applied.result["signer_fingerprint"],
            "receipt": applied.receipt.digest()?,
            "capacity_amendment": capacity_amendment,
        }))?;
    } else {
        console.text(&format!(
            "Installed signed node policy: {}\n",
            installed.display()
        ))?;
        if let Some(amendment) = &capacity_amendment {
            let already = amendment["already_applied"].as_bool().unwrap_or(false);
            console.text(&format!(
                "Capacity issuance {} policy {}{}\n",
                if already {
                    "already carries"
                } else {
                    "amended to"
                },
                amendment["policy_digest"].as_str().unwrap_or("?"),
                amendment["document_digest"]
                    .as_str()
                    .map(|digest| format!(" (document {digest})"))
                    .unwrap_or_default()
            ))?;
        }
    }
    Ok(())
}

/// `ryeos node policy-apply --accept-shipped`: the operator accepts the
/// shipped value an upgrade left in place of their own section. The request
/// pins each section and the digest of the shipped value read now; the
/// signed offline operation applies it locally through this process's host
/// and writes the node-signed acceptance. It is signed by the node's own
/// operator and never queued for a daemon.
fn run_node_policy_accept_shipped(
    args: &NodePolicyApplyArgs,
    console: &crate::tty::Console,
) -> Result<()> {
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(&app_root)?;
    let bodies =
        crate::node_upgrade::current_section_bodies(&app_root, args.bundle_source.clone())?;
    let record = ryeos_node::unreapplied_sections::load_not_reapplied(&app_root)?;
    let planned = ryeos_node::unreapplied_sections::plan_acceptances(
        record.as_ref(),
        &args.accept_shipped,
        &bodies.shipped,
    )?;
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.policy.accept-shipped",
        serde_json::to_value(ryeos_node::unreapplied_sections::AcceptShippedArguments {
            sections: planned,
        })?,
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
    )?;
    let accepted = applied.result["accepted"].clone();
    let record = ryeos_node::unreapplied_sections::acceptances_path(&app_root);
    if args.json {
        crate::tty::write_json(&serde_json::json!({
            "status": "accepted",
            "accepted": accepted,
            "record": record,
            "receipt": applied.receipt.digest()?,
        }))?;
    } else {
        for entry in accepted.as_array().into_iter().flatten() {
            console.text(&format!(
                "Accepted the shipped value of `{}` ({})\n",
                entry["section"].as_str().unwrap_or("?"),
                entry["shipped_digest"]
                    .as_str()
                    .unwrap_or("the profile has no such section")
            ))?;
        }
        console.text(&format!("Recorded in {}\n", record.display()))?;
    }
    Ok(())
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node reset accounting-ledger",
    about = "Remove an accounting ledger of an older format, with its financial anchor",
    long_about = "The one cure for an accounting ledger whose stored format is older than this build. The daemon must be stopped. The ledger (accounting.sqlite3 with its WAL and shm files), its accounting.initialized marker and its financial anchor are removed together, in one step; the credential binding key is kept. The old ledger is not read, so its unsettled reservations and spend are lost: copy the file first if you want to keep it. A ledger at this build's version or a newer one is refused. Before anything is removed, a record signed under your operator key is appended to accounting.resets in runtime state; if that write fails nothing is removed.",
    no_binary_name = true
)]
struct NodeAccountingLedgerResetArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Required acknowledgement that unsettled reservations and spend in the
    /// old ledger are lost.
    #[arg(long)]
    confirm: bool,

    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

fn run_node_accounting_ledger_reset_command(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeAccountingLedgerResetArgs>(argv, console)? else {
        return Ok(());
    };
    if !args.confirm {
        return Err(anyhow::Error::new(
            ryeos_node::accounting_reset::AccountingResetRefusal::confirm_required(),
        ));
    }
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    // Read what the operator consents to before signing: the stored schema and
    // the ledger file's digest. The handler reads both again under its locks.
    let runtime_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.clone()).state();
    let consent = ryeos_node::accounting_reset::inspect_current_for_consent(&runtime_dir)?;
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.reset.accounting-ledger",
        serde_json::to_value(ryeos_node::accounting_reset::ResetArguments {
            confirm: true,
            stored_schema: consent.stored_schema,
            ledger_sha256: consent.ledger_sha256,
        })?,
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
    )?;
    let receipt: ryeos_node::accounting_reset::AccountingResetReceipt =
        serde_json::from_value(applied.result).context("read the accounting reset receipt")?;
    if args.json {
        crate::tty::write_json(&serde_json::json!({
            "status": "reset",
            "receipt": receipt,
        }))?;
        return Ok(());
    }
    let anchor = match &receipt.anchor {
        ryeos_node::accounting_reset::AnchorEvidence::Unreadable(text) => text.clone(),
        ryeos_node::accounting_reset::AnchorEvidence::Record {
            site,
            ledger_epoch,
            financial_high_water,
            financial_chain_digest,
        } => format!(
            "site {site}, epoch {ledger_epoch}, high water {financial_high_water}, chain {financial_chain_digest}"
        ),
    };
    let mut status =
        crate::tty::StatusBanner::new(crate::tty::Tone::Good, "ACCOUNTING LEDGER RESET COMPLETE");
    status.rows = vec![
        crate::tty::Row::key_value("old schema", receipt.old_schema.to_string()),
        crate::tty::Row::key_value("files removed", receipt.files_removed.join(", ")),
        crate::tty::Row::key_value("old anchor", anchor),
        crate::tty::Row::key_value("held funds", receipt.held.clone()),
        crate::tty::Row::key_value(
            "credential binding key",
            receipt.credential_binding_key.clone(),
        ),
        crate::tty::Row::key_value("record", receipt.record_path.clone()),
    ];
    console.success(&status)?;
    Ok(())
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node reset replay-indexes",
    about = "Activate the current replay-index contract",
    long_about = "Perform the explicit clean-cut replay-index activation. The daemon must be stopped. A stale epoch retires every replay-index row, including provider-call rows, so provider-call idempotence keys are discarded: an interrupted provider call is not recognized as already made. Run it only with no execution in flight; otherwise use the execution-history reset. Current indexes are unchanged. Credentials, thread history, CAS content, sync state, admission attestations, and accounting state are preserved.",
    no_binary_name = true
)]
struct NodeReplayResetArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Required acknowledgement that predecessor replay indexes are discarded.
    #[arg(long)]
    confirm: bool,

    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

fn run_node_replay_reset_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeReplayResetArgs>(argv, console)? else {
        return Ok(());
    };
    if !args.confirm {
        anyhow::bail!("resetting predecessor replay indexes requires --confirm");
    }
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.reset.replay-indexes",
        serde_json::json!({}),
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
    )?;
    let report = host
        .take_captured()
        .replay_indexes
        .context("the replay-index reset reported no activation")?;
    let path = applied.result["database"].clone();
    if args.json {
        crate::tty::write_json(&serde_json::json!({
            "status": "activated",
            "database": path,
            "replay_indexes": report,
            "native_connections": applied.result["native_connections"],
        }))?;
    } else {
        let mut status =
            crate::tty::StatusBanner::new(crate::tty::Tone::Good, "REPLAY INDEX RESET COMPLETE");
        status.detail = path.as_str().map(str::to_owned);
        status.rows = vec![
            crate::tty::Row::key_value("replay indexes", replay_reset_summary(report)),
            crate::tty::Row::key_value(
                "preserved",
                "credentials, thread history, CAS bytes and non-replay operational state",
            ),
        ];
        console.success(&status)?;
    }
    Ok(())
}

fn replay_reset_summary(report: ryeos_state::operational::ReplayIndexResetReport) -> String {
    use ryeos_state::operational::ReplayIndexResetScope;
    let scope = match report.scope {
        ReplayIndexResetScope::Unchanged => "unchanged",
        ReplayIndexResetScope::AllReplayRecords => {
            "retire all replay rows, including provider-call rows"
        }
        ReplayIndexResetScope::AbsentStore => {
            "no operational store; the next start creates a fresh one"
        }
    };
    format!(
        "epoch {} -> {}: {scope}",
        report.stored_epoch, report.current_epoch
    )
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node reset external-content-bindings",
    about = "Discard predecessor external-content bindings",
    long_about = "Perform the explicit clean-cut external-content manifest activation. The daemon must be stopped. Every predecessor external-content binding head is retired; CAS objects remain reclaimable and all required content must be imported and rebound under the current schema.",
    no_binary_name = true
)]
struct NodeExternalContentResetArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Inspect the number of binding heads without retiring them.
    #[arg(long)]
    dry_run: bool,

    /// Required acknowledgement that every external-content binding is discarded.
    #[arg(long)]
    confirm: bool,

    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

fn run_node_external_content_reset_command(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeExternalContentResetArgs>(argv, console)? else {
        return Ok(());
    };
    if !args.dry_run && !args.confirm {
        anyhow::bail!("resetting predecessor external-content bindings requires --confirm");
    }
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    let (bindings, native_connections) = if args.dry_run {
        // A preview changes nothing, so it is not an operation: it only needs
        // the existing lock held read-only to prove the daemon is stopped.
        let config =
            ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
                app_root: Some(app_root.clone()),
                ..Default::default()
            })
            .context("load local node configuration for external-content binding reset")?;
        let state_lock = ryeos_node_runtime::state_lock::StateLock::acquire_existing_read_only(
            &ryeos_node_runtime::state_lock::default_lock_path(&config.app_root),
        )
        .context("external-content binding reset requires the daemon to be stopped")?;
        let reset =
            ryeos_app::offline_native::reset_external_content_bindings(&config, &state_lock, true)
                .context("reset external-content bindings through the offline native host")?;
        (
            serde_json::json!(reset.bindings),
            serde_json::json!(reset.facts.tickets_issued),
        )
    } else {
        let host = crate::offline_apply::CliHost::new();
        let applied = host.apply(
            &app_root,
            "node.reset.external-content-bindings",
            serde_json::json!({}),
            std::collections::BTreeMap::new(),
            std::collections::BTreeMap::new(),
        )?;
        (
            applied.result["bindings"].clone(),
            applied.result["native_connections"].clone(),
        )
    };
    if args.json {
        crate::tty::write_json(&serde_json::json!({
            "status": if args.dry_run { "inspected" } else { "retired" },
            "bindings": bindings,
            "requires_reimport": !args.dry_run,
            "native_connections": native_connections,
        }))?;
    } else if args.dry_run {
        console.text(&format!(
            "External-content binding reset preview: {bindings} binding head(s) would be retired.\n"
        ))?;
    } else {
        console.text(&format!(
            "External-content binding cutover complete: retired {bindings} binding head(s).\nAll required realizations must be imported and rebound before launch.\n"
        ))?;
    }
    Ok(())
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node reset bundle-events",
    about = "Retire bundle-event chains written before they were keyed by owner",
    long_about = "Retire every bundle-event chain and idempotency head that has no owner in its name. After the upgrade that keyed bundle events by the identity that ran them, no caller can read the older ones; they stay on disk and keep what they hold alive until this is run. The daemon must be stopped. Heads keyed by owner are untouched, and the next garbage collection frees the objects only the retired heads reached. --dry-run only counts.",
    no_binary_name = true
)]
struct NodeBundleEventResetArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Count the heads without retiring them.
    #[arg(long)]
    dry_run: bool,

    /// Required acknowledgement that the older bundle-event chains are discarded.
    #[arg(long)]
    confirm: bool,

    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

fn run_node_bundle_event_reset_command(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeBundleEventResetArgs>(argv, console)? else {
        return Ok(());
    };
    if !args.dry_run && !args.confirm {
        anyhow::bail!("retiring the older bundle-event chains requires --confirm");
    }
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    let (heads, unrecognised, native_connections) = if args.dry_run {
        // A preview changes nothing, so it is not an operation: it only needs
        // the existing lock held read-only to prove the daemon is stopped.
        let config =
            ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
                app_root: Some(app_root.clone()),
                ..Default::default()
            })
            .context("load local node configuration for bundle-event reset")?;
        let state_lock = ryeos_node_runtime::state_lock::StateLock::acquire_existing_read_only(
            &ryeos_node_runtime::state_lock::default_lock_path(&config.app_root),
        )
        .context("bundle-event reset requires the daemon to be stopped")?;
        let reset = ryeos_app::offline_native::reset_bundle_events(&config, &state_lock, true)
            .context("reset bundle events through the offline native host")?;
        (
            serde_json::json!(reset.heads),
            serde_json::json!(reset.unrecognised),
            serde_json::json!(reset.facts.tickets_issued),
        )
    } else {
        let host = crate::offline_apply::CliHost::new();
        let applied = host.apply(
            &app_root,
            "node.reset.bundle-events",
            serde_json::json!({}),
            std::collections::BTreeMap::new(),
            std::collections::BTreeMap::new(),
        )?;
        (
            applied.result["heads"].clone(),
            applied.result["unrecognised"].clone(),
            applied.result["native_connections"].clone(),
        )
    };
    let unrecognised_note = match unrecognised.as_u64() {
        Some(0) | None => String::new(),
        Some(count) => format!(" {count} head(s) of an unrecognised shape were left in place."),
    };
    if args.json {
        crate::tty::write_json(&serde_json::json!({
            "status": if args.dry_run { "inspected" } else { "retired" },
            "heads": heads,
            "unrecognised": unrecognised,
            "native_connections": native_connections,
        }))?;
    } else if args.dry_run {
        console.text(&format!(
            "Bundle-event reset preview: {heads} older head(s) would be retired.{unrecognised_note}\n"
        ))?;
    } else {
        console.text(&format!(
            "Bundle-event reset complete: retired {heads} older head(s). The next garbage collection frees what only they reached.{unrecognised_note}\n"
        ))?;
    }
    Ok(())
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node large-objects purge-quarantine",
    about = "Discard the damaged large objects scrub quarantined",
    long_about = "Remove every large object, and its sidecar, that `external-content scrub` moved into quarantine because its bytes no longer matched their hash, and every quarantine marker of an object held in place by reference. A marker holds no bytes and moves nothing: the file in its import root is never touched. The daemon must be stopped. Quarantined copies are kept as evidence and count against the large-object budget until this is run; nothing else removes them. Served objects, bindings and staging are untouched. --dry-run only counts.",
    no_binary_name = true
)]
struct NodeLargeObjectQuarantinePurgeArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Count the quarantined objects without removing them.
    #[arg(long)]
    dry_run: bool,

    /// Required acknowledgement that the quarantined evidence is discarded.
    #[arg(long)]
    confirm: bool,

    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

fn run_node_large_object_quarantine_purge_command(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeLargeObjectQuarantinePurgeArgs>(argv, console)?
    else {
        return Ok(());
    };
    if !args.dry_run && !args.confirm {
        anyhow::bail!("purging the large-object quarantine requires --confirm");
    }
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    let report = if args.dry_run {
        // A preview changes nothing, so it is not an operation: it only needs
        // the existing lock held read-only to prove the daemon is stopped.
        let config =
            ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
                app_root: Some(app_root.clone()),
                ..Default::default()
            })
            .context("load local node configuration for large-object quarantine purge")?;
        let state_lock = ryeos_node_runtime::state_lock::StateLock::acquire_existing_read_only(
            &ryeos_node_runtime::state_lock::default_lock_path(&config.app_root),
        )
        .context("large-object quarantine purge requires the daemon to be stopped")?;
        serde_json::to_value(
            ryeos_app::operator_external_content::purge_quarantined_large_objects(
                &config,
                &state_lock,
                true,
            )
            .context("inspect the large-object quarantine")?,
        )?
    } else {
        let host = crate::offline_apply::CliHost::new();
        host.apply(
            &app_root,
            "node.large-objects.purge-quarantine",
            serde_json::json!({}),
            std::collections::BTreeMap::new(),
            std::collections::BTreeMap::new(),
        )?
        .result
    };
    if args.json {
        crate::tty::write_json(&report)?;
        return Ok(());
    }
    let objects = report["objects"].as_u64().unwrap_or_default();
    let bytes = report["bytes"].as_u64().unwrap_or_default();
    let markers = report["reference_markers"].as_u64().unwrap_or_default();
    if args.dry_run {
        console.text(&format!(
            "Large-object quarantine preview: {objects} damaged object(s), {bytes} byte(s), {markers} reference marker(s) would be removed.\n"
        ))?;
    } else {
        console.text(&format!(
            "Large-object quarantine purged: removed {objects} damaged object(s), {bytes} byte(s), {markers} reference marker(s).\n"
        ))?;
    }
    Ok(())
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node reset authorization",
    about = "Discard every authorized-key grant and recreate only the local operator grant",
    long_about = "Perform the explicit no-backcompat authorized-key cutover. The daemon must be stopped. Every local-client, remote-node, and remote-principal grant is discarded atomically; only the configured local operator key is re-authorized. Remote nodes and forwarded operators must be authorized again.",
    no_binary_name = true
)]
struct NodeAuthResetArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Required acknowledgement that every existing authorization is discarded.
    #[arg(long)]
    confirm: bool,

    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

fn run_node_auth_reset_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeAuthResetArgs>(argv, console)? else {
        return Ok(());
    };
    if !args.confirm {
        anyhow::bail!("resetting every authorized key requires --confirm");
    }
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.reset.authorization",
        serde_json::json!({}),
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
    )?;
    let discarded = applied.receipt.body.discarded_grant_digests.len();
    let operator = applied.result["operator_fingerprint"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    if args.json {
        crate::tty::write_json(&serde_json::json!({
            "discarded_grants": discarded,
            "operator_fingerprint": operator,
            "authorized_keys_dir": applied.result["authorized_keys_dir"],
            "receipt": applied.receipt.digest()?,
        }))?;
    } else {
        let mut status =
            crate::tty::StatusBanner::new(crate::tty::Tone::Good, "AUTHORIZATION RESET COMPLETE");
        status.rows = vec![
            crate::tty::Row::key_value("discarded grants", discarded.to_string()),
            crate::tty::Row::key_value("operator", operator),
            crate::tty::Row::key_value("remote nodes", "re-admission required"),
        ];
        console.success(&status)?;
    }
    Ok(())
}

// ── ryeos node authorization revoke ──────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node authorization revoke",
    about = "Revoke an authorized-key grant on a stopped node, leaving a node-signed tombstone",
    long_about = "Revoke one authorized-key grant while the daemon is stopped, for example after a key compromise found while the node is down. The grant digest gets a node-signed tombstone before the grant file is removed, so a restored copy stays refused; a new grant for the same key is allowed. Grants the revoked key granted are revoked too unless --keep-delegates is given. Rerunning converges; an unknown fingerprint is refused. This is the only way to revoke the configured operator's own grant. Live threads and schedules are handled by the running node: use `ryeos revoke-key` for those.",
    no_binary_name = true
)]
struct NodeAuthRevokeArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Fingerprint (64 lowercase hex) of the grant to revoke.
    #[arg(long)]
    fingerprint: String,

    /// Why the grant is revoked, recorded in the tombstone.
    #[arg(long)]
    reason: String,

    /// Revoke only the named grant, not the grants it granted.
    #[arg(long)]
    keep_delegates: bool,

    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

fn run_node_auth_revoke_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeAuthRevokeArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.authorization.revoke",
        serde_json::json!({
            "fingerprint": args.fingerprint,
            "reason": args.reason,
            "keep_delegates": args.keep_delegates,
        }),
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
    )?;
    let revoked = applied.result["revoked"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if args.json {
        crate::tty::write_json(&serde_json::json!({
            "revoked": revoked,
            "receipt": applied.receipt.digest()?,
        }))?;
    } else {
        let mut status = crate::tty::StatusBanner::new(crate::tty::Tone::Good, "GRANT REVOKED");
        status.rows = revoked
            .iter()
            .map(|grant| {
                crate::tty::Row::key_value(
                    grant["fingerprint"].as_str().unwrap_or_default(),
                    if grant["already_revoked"].as_bool().unwrap_or(false) {
                        "already revoked".to_owned()
                    } else if let Some(from) = grant["cascaded_from"].as_str() {
                        format!("revoked (delegate of {from})")
                    } else {
                        "revoked".to_owned()
                    },
                )
            })
            .collect();
        console.success(&status)?;
    }
    Ok(())
}

// ── ryeos node reset execution-history-scratch ───────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node reset execution-history-scratch",
    about = "Clear execution-history reset scratch the next reset cannot settle",
    long_about = "Remove every offline execution-history reset record, inspection copy, reset temporary and inert staged operation file, and a thread-history discard marker of a retired schema. The daemon must be stopped. An ordinary `ryeos node reset execution-history` settles an interrupted attempt by itself; use this when it refuses and names this command. The staged operation of an operation State still marks active is kept, so the next reset resumes it. Names outside the reset's own grammar in its directories, and entries not of the kind their name declares, are left in place and reported; a reset still refuses while they remain, so remove them by hand. --dry-run only inspects.",
    no_binary_name = true
)]
struct ExecutionHistoryScratchArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Required acknowledgement that the reset scratch is removed.
    #[arg(long)]
    confirm: bool,

    /// Report what would be removed without removing anything.
    #[arg(long)]
    dry_run: bool,

    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

fn run_execution_history_scratch_command(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<ExecutionHistoryScratchArgs>(argv, console)? else {
        return Ok(());
    };
    if !args.dry_run && !args.confirm {
        anyhow::bail!("clearing execution-history reset scratch requires --confirm");
    }
    let report = if args.dry_run {
        // A preview changes nothing, so it is not an operation.
        ryeos_app::execution_history_reset::repair_execution_history_scratch(
            &ryeos_app::execution_history_reset::ExecutionHistoryScratchRepairOptions {
                app_root: args.app_root,
                dry_run: true,
            },
        )
        .context("execution-history scratch repair failed")?
    } else {
        let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
        let host = crate::offline_apply::CliHost::new();
        host.apply(
            &app_root,
            "node.reset.execution-history-scratch",
            serde_json::json!({}),
            std::collections::BTreeMap::new(),
            std::collections::BTreeMap::new(),
        )?;
        host.take_captured()
            .scratch
            .context("the scratch repair reported nothing")?
    };
    if args.json {
        crate::tty::write_json(&report)?;
        return Ok(());
    }
    let location = |location: ryeos_app::execution_history_reset::ScratchLocation| match location {
        ryeos_app::execution_history_reset::ScratchLocation::Ledger => "ledger",
        ryeos_app::execution_history_reset::ScratchLocation::Inspections => "inspections",
        ryeos_app::execution_history_reset::ScratchLocation::RuntimeNamespace => "runtime",
    };
    let list = |entries: &[ryeos_app::execution_history_reset::ScratchEntry]| {
        if entries.is_empty() {
            "none".to_owned()
        } else {
            entries
                .iter()
                .map(|entry| format!("{}/{}", location(entry.location), entry.name))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    let mut status = crate::tty::StatusBanner::new(
        if report.left.is_empty() {
            crate::tty::Tone::Good
        } else {
            crate::tty::Tone::Warn
        },
        if report.dry_run {
            "EXECUTION HISTORY SCRATCH PREVIEW"
        } else {
            "EXECUTION HISTORY SCRATCH CLEARED"
        },
    );
    status.detail = Some(report.app_root.display().to_string());
    status.rows = vec![
        crate::tty::Row::key_value(
            if report.dry_run {
                "would remove"
            } else {
                "removed"
            },
            list(&report.removed),
        ),
        crate::tty::Row::key_value(
            "left in place",
            if report.left.is_empty() {
                list(&report.left)
            } else {
                format!(
                    "{}; a reset still refuses while these remain: remove them by hand",
                    list(&report.left)
                )
            },
        ),
        crate::tty::Row::key_value(
            "retired discard marker",
            report.retired_marker_schema.map_or_else(
                || "none".to_owned(),
                |schema| format!("schema {schema} cleared"),
            ),
        ),
        crate::tty::Row::key_value(
            "active operation kept",
            report
                .active_operation
                .clone()
                .unwrap_or_else(|| "none".to_owned()),
        ),
    ];
    console.success(&status)?;
    Ok(())
}

// ── ryeos node reset execution-history ───────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node reset execution-history",
    about = "Retire the local execution-history epoch while the daemon is stopped",
    long_about = "Retire every authoritative thread-chain head, clear execution recovery rows/files and scheduler fire history, activate stale replay indexes, and publish an empty current thread projection. Replay activation of a stale epoch retires every replay row, including provider-call rows. This is an offline schema/authority reset, not storage garbage collection. Principal and deployed project HEADs are preserved unless --include-project-heads is selected. Node identity, trust, config, installed bundles, vault data, signed schedule definitions, operational sync/admission state, and independently retained logs/caches are preserved. Restart the daemon and run ordinary `ryeos maintenance gc` later to reclaim newly unreachable CAS storage.",
    no_binary_name = true
)]
struct ExecutionHistoryResetArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Also retire every principal and deployed project HEAD for an immutable object-schema cutover.
    #[arg(long = "include-project-heads")]
    include_project_heads: bool,

    /// Required acknowledgement for destructive execution-history retirement.
    #[arg(long)]
    confirm: bool,

    /// Required acknowledgement for destructive project-HEAD retirement.
    #[arg(long = "confirm-project-heads")]
    confirm_project_heads: bool,

    /// Inspect and report without mutating any store.
    #[arg(long)]
    dry_run: bool,

    /// Emit structured JSON instead of human-readable text.
    #[arg(long)]
    json: bool,

    /// Exact predecessor runtime schema epoch for an idempotent hosted cut.
    #[arg(long = "schema-cut-from", requires = "schema_cut_to")]
    schema_cut_from: Option<u32>,

    /// Exact current runtime schema epoch for an idempotent hosted cut.
    #[arg(long = "schema-cut-to", requires = "schema_cut_from")]
    schema_cut_to: Option<u32>,

    /// Attest that this host has rebooted since the Runtime store's process
    /// scope lifetime fence was written. A fence this binary cannot read is
    /// then discarded instead of refusing the reset; where its boot id is
    /// still readable it must differ from the current boot. Recorded in the
    /// report.
    #[arg(long = "discard-unreadable-lifetime-fence-after-reboot")]
    discard_unreadable_lifetime_fence_after_reboot: bool,
}

impl ExecutionHistoryResetArgs {
    fn validate(&self) -> Result<()> {
        if !self.dry_run && !self.confirm {
            anyhow::bail!("resetting all execution history requires --confirm");
        }
        if self.include_project_heads && !self.dry_run && !self.confirm_project_heads {
            anyhow::bail!(
                "resetting principal and deployed project HEADs requires --confirm-project-heads"
            );
        }
        if matches!((self.schema_cut_from, self.schema_cut_to), (Some(from), Some(to)) if from == to)
        {
            anyhow::bail!("execution-history schema cut must name distinct epochs");
        }
        Ok(())
    }
}

fn run_execution_history_reset_command(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<ExecutionHistoryResetArgs>(argv, console)? else {
        return Ok(());
    };
    args.validate()?;

    let app_root = ryeos_node::NodeConfig::load_local(args.app_root.clone())?.app_root;
    let progress =
        crate::tty::ExecutionHistoryResetProgress::new(!args.json, console.capabilities());
    let mut capacity_cut = None;
    let (report, progress) = if args.dry_run {
        // A preview changes nothing, so it is not an operation; it only needs
        // the existing lock held read-only.
        let options =
            ryeos_app::execution_history_reset::ExecutionHistoryResetOptions {
                app_root: Some(app_root.clone()),
                dry_run: true,
                discard_project_heads: args.include_project_heads,
                schema_cut: args
                    .schema_cut_from
                    .zip(args.schema_cut_to)
                    .map(|(from, to)| {
                        ryeos_app::execution_history_reset::ExecutionHistorySchemaCut { from, to }
                    }),
                discard_unreadable_lifetime_fence_after_reboot: args
                    .discard_unreadable_lifetime_fence_after_reboot,
            };
        // The stopped node's installed, trusted composition decides whether
        // the scheduler participant takes part, exactly as daemon startup
        // decides it. An unselected scheduler is never opened or created; the
        // reset then proves the runtime holds no scheduler namespace instead.
        let participant = crate::offline_apply::scheduler_participant(&app_root)?;
        let mut progress = progress;
        let report = match progress.as_mut() {
            Some(progress) => {
                let mut observer =
                    |event: &ryeos_app::execution_history_reset::ExecutionHistoryResetProgress| {
                        progress.observe(event);
                    };
                ryeos_app::execution_history_reset::run_execution_history_reset_with_progress(
                    &options,
                    participant.as_deref(),
                    &mut observer,
                )
            }
            None => ryeos_app::execution_history_reset::run_execution_history_reset(
                &options,
                participant.as_deref(),
            ),
        }
        .context("offline execution-history reset failed")?;
        (report, progress)
    } else {
        let host = crate::offline_apply::CliHost::new().with_progress(progress);
        host.apply(
            &app_root,
            "node.reset.execution-history",
            serde_json::to_value(
                ryeos_node::offline_operation::handlers::ExecutionHistoryResetArguments {
                    discard_project_heads: args.include_project_heads,
                    schema_cut: args
                        .schema_cut_from
                        .zip(args.schema_cut_to)
                        .map(|(from, to)| {
                            ryeos_node::offline_operation::handlers::SchemaCutArguments { from, to }
                        }),
                    discard_unreadable_lifetime_fence_after_reboot: args
                        .discard_unreadable_lifetime_fence_after_reboot,
                },
            )?,
            std::collections::BTreeMap::new(),
            std::collections::BTreeMap::new(),
        )?;
        host.finish_progress()?;
        let captured = host.take_captured();
        capacity_cut = captured.native_capacity_cut;
        let report = captured
            .execution_history
            .context("the reset reported nothing")?;
        (report, None)
    };
    if args.json {
        crate::tty::write_json(&report)?;
        return Ok(());
    }

    if let Some(progress) = progress {
        progress.finish()?;
    }
    let mut status = crate::tty::StatusBanner::new(
        crate::tty::Tone::Good,
        if report.dry_run {
            "EXECUTION HISTORY SCAN COMPLETE"
        } else if !report.performed {
            "EXECUTION HISTORY SCHEMA ALREADY CURRENT"
        } else {
            "EXECUTION HISTORY RESET COMPLETE"
        },
    );
    status.detail = Some(report.app_root.display().to_string());
    status.rows = vec![
        crate::tty::Row::key_value("chain heads", report.chain_heads.to_string()),
        crate::tty::Row::key_value("project heads", report.project_heads.to_string()),
        crate::tty::Row::key_value(
            "replay indexes",
            replay_reset_summary(report.replay_indexes),
        ),
        crate::tty::Row::key_value(
            "chain/recovery artifacts",
            (report.chain_ref_artifacts + report.pending_transitions).to_string(),
        ),
        crate::tty::Row::key_value("retirement fences", report.retirement_fences.to_string()),
        crate::tty::Row::key_value(
            "evidence obligations",
            report.evidence_obligations.to_string(),
        ),
        crate::tty::Row::key_value(
            "runtime rows",
            report.runtime_rows.total_rows().map_or_else(
                || "unavailable (incompatible schema)".to_string(),
                |rows| rows.to_string(),
            ),
        ),
        crate::tty::Row::key_value(
            "thread runtime artifacts",
            report.thread_runtime_artifacts.to_string(),
        ),
        crate::tty::Row::key_value(
            "scheduler rows",
            report.scheduler_rows.total_rows().map_or_else(
                || "unavailable (incompatible schema)".to_string(),
                |rows| rows.to_string(),
            ),
        ),
        // The dry run counts the fire journal files it would retire; a
        // performed reset counts the signed retirement records it published.
        crate::tty::Row::key_value(
            if report.dry_run {
                "scheduler fire journal files"
            } else {
                "scheduler retirement records"
            },
            report.scheduler_journal_artifacts.to_string(),
        ),
        crate::tty::Row::key_value(
            "old projection stores",
            report.projection.superseded_instances_deleted.to_string(),
        ),
        crate::tty::Row::key_value(
            "unreadable lifetime fence",
            match &report.lifetime_fence_discard {
                None => "none".to_owned(),
                Some(discard) => match (&discard.stored_boot_id, discard.boot_id_verified) {
                    (Some(boot_id), true) => format!(
                        "discarded after attested reboot; stored boot {boot_id} differs from the current boot ({})",
                        discard.reason
                    ),
                    _ => format!(
                        "discarded on the operator's reboot attestation alone; its boot id is unreadable ({})",
                        discard.reason
                    ),
                },
            },
        ),
        crate::tty::Row::key_value(
            "Q local custody settled",
            match &report.qualification_custody {
                None => "none open".to_owned(),
                Some(custody) => format!(
                    "{} Q local start(s): {} workspace root(s) and {} state root(s) {}, {} absent; {} guest scratch row(s): {} root(s) {}, {} absent",
                    custody.local_starts,
                    custody.workspace_roots_removed,
                    custody.state_roots_removed,
                    if custody.performed {
                        "removed"
                    } else {
                        "to remove"
                    },
                    custody.workspace_roots_absent + custody.state_roots_absent,
                    custody.scratch_rows,
                    custody.scratch_roots_removed,
                    if custody.performed {
                        "removed"
                    } else {
                        "to remove"
                    },
                    custody.scratch_roots_absent,
                ),
            },
        ),
        crate::tty::Row::key_value(
            "native capacity records of the previous schema",
            capacity_cut
                .as_ref()
                .map_or_else(|| "not part of this run".to_owned(), |cut| cut.summary()),
        ),
        crate::tty::Row::key_value("reservation released", report.released_sha256.clone()),
        crate::tty::Row::key_value(
            "interrupted attempts settled",
            if report.recovered.is_empty() {
                "none".to_owned()
            } else {
                report
                    .recovered
                    .iter()
                    .map(|recovered| {
                        let applied = match recovered.applied {
                            Some(ryeos_app::execution_history_reset::RecoveredApplied::Applied) => ", applied",
                            Some(ryeos_app::execution_history_reset::RecoveredApplied::Resumed) => ", resumed",
                            Some(ryeos_app::execution_history_reset::RecoveredApplied::NotApplied) | None => "",
                        };
                        let outcome = match recovered.outcome {
                            ryeos_app::execution_history_reset::RecoveredReleaseOutcome::Completed => "completed",
                            ryeos_app::execution_history_reset::RecoveredReleaseOutcome::Abandoned => "abandoned",
                        };
                        format!("{} ({outcome}{applied})", recovered.operation_id)
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        ),
    ];
    if report.performed {
        status.rows.push(crate::tty::Row::key_value(
            "storage reclamation",
            "run `ryeos maintenance gc` after restart",
        ));
    }
    console.success(&status)?;
    Ok(())
}

/// A lifecycle command's failure. Its messages come from the node libraries,
/// so the fix is the command's own: the node-doctor route unless the verb
/// names a better one with `map_local_err_with`.
fn map_local_err(e: anyhow::Error) -> CliError {
    map_local_err_with(crate::error::fix::NODE)(e)
}

fn map_local_err_with(fix: &'static str) -> impl Fn(anyhow::Error) -> CliError {
    move |e| {
        if let Some(error) = e.downcast_ref::<ReportedLocalFailure>() {
            return CliError::Reported {
                detail: error.to_string(),
            };
        }
        if let Some(error) = e.downcast_ref::<std::io::Error>() {
            return CliError::Io(std::io::Error::new(error.kind(), error.to_string()));
        }
        let fix = if e.downcast_ref::<LifecycleUsage>().is_some() {
            crate::error::fix::USAGE
        } else {
            fix
        };
        CliError::from_local_chain(None, e.as_ref(), format!("{e:#}"), fix)
    }
}

// ── ryeos identity ────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos identity",
    about = "Print the local node public identity without contacting the daemon",
    no_binary_name = true
)]
struct IdentityArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Emit the exact structured identity document.
    #[arg(long)]
    json: bool,
}

fn run_identity_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<IdentityArgs>(argv, console)? else {
        return Ok(());
    };
    let report = ryeos_core_tools::actions::inspect::identity::run_identity(
        ryeos_core_tools::actions::inspect::identity::IdentityParams {
            system_space_dir: args.app_root.map(|p| p.to_string_lossy().into_owned()),
            project_path: None,
        },
    )
    .context("ryeos identity failed")?;
    if args.json {
        crate::tty::write_json(&report)?;
    } else {
        let mut section = crate::tty::Section::named("node");
        if let Some(values) = report.as_object() {
            for (key, value) in values {
                let rendered = value
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| value.to_string());
                section.rows.push(crate::tty::Row::key_value(key, rendered));
            }
        }
        let mut document = crate::tty::Document::titled("NODE IDENTITY");
        document.sections.push(section);
        console.document(&document)?;
    }
    Ok(())
}

// ── ryeos init ──────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos init",
    about = "Bootstrap user + node keys, discover and install bundles, pin publisher keys",
    no_binary_name = true
)]
struct InitArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// TCP endpoint persisted in this node's bootstrap configuration.
    #[arg(long)]
    bind: Option<SocketAddr>,

    /// Local lifecycle endpoint persisted with the TCP endpoint.
    #[arg(long)]
    uds_path: Option<PathBuf>,

    /// Source directory containing bundle subdirectories.
    /// Each immediate child with a `.ryeos/` subdirectory is installed as a bundle.
    /// Defaults to the bundle tree beside the running binary
    /// (`<prefix>/share/ryeos` for `<prefix>/bin/ryeos`).
    /// Override for dev (`bundles`), Docker (`/opt/ryeos`), etc.
    #[arg(long)]
    source: Option<PathBuf>,

    /// Additional publisher trust doc(s) to pin before verifying bundles.
    /// Each file should be a PUBLISHER_TRUST.toml with public_key and fingerprint.
    /// Repeatable: `--trust-file a.toml --trust-file b.toml`.
    /// Non-official/dev publisher keys must be supplied explicitly.
    #[arg(long = "trust-file", action = clap::ArgAction::Append)]
    trust_files: Vec<PathBuf>,

    /// Explicit publisher-signed node init profile from the source-root init
    /// namespace (for example `hosted-workflow`). Required on fresh nodes.
    #[arg(long)]
    node_profile: Option<String>,

    /// Host class naming the kind of host this node runs on (for example
    /// `local` for a host the operator runs, `hosted` for a hosting
    /// provider's container). Required with --node-profile; it must be a
    /// class the profile declares, and it selects that profile's floor for
    /// the class. It is fixed at initialization.
    #[arg(long, requires = "node_profile")]
    host_class: Option<String>,

    /// Immutable OCI digest of the substrate image executing this node.
    #[arg(long, requires = "substrate_protocol")]
    substrate_image_digest: Option<String>,

    /// Nonzero bundle compatibility protocol implemented by that substrate.
    #[arg(long, requires = "substrate_image_digest")]
    substrate_protocol: Option<u32>,

    /// Replace an existing complete policy generation from --node-profile in
    /// this same stopped-node init transaction.
    #[arg(
        long,
        requires_all = ["node_profile", "confirm_node_policy_generation_replacement"]
    )]
    replace_node_policy_generation: bool,

    /// Keep this section's installed policy during the replacement
    /// (repeatable). Recorded operator sections carry forward on their own.
    #[arg(
        long = "keep-section",
        action = clap::ArgAction::Append,
        requires = "replace_node_policy_generation"
    )]
    keep_sections: Vec<String>,

    /// Take this section from the new profile even if an operator applied it
    /// (repeatable).
    #[arg(
        long = "reset-section",
        action = clap::ArgAction::Append,
        requires = "replace_node_policy_generation"
    )]
    reset_sections: Vec<String>,

    /// Required acknowledgement for --replace-node-policy-generation.
    #[arg(long, requires = "replace_node_policy_generation")]
    confirm_node_policy_generation_replacement: bool,

    /// Move the recorded substrate identity to the image named by
    /// --substrate-image-digest during that replacement. Only the image
    /// digest may differ from the record.
    #[arg(
        long,
        requires_all = [
            "replace_node_policy_generation",
            "substrate_image_digest",
            "confirm_substrate_identity_replacement"
        ]
    )]
    replace_substrate_identity: bool,

    /// Required acknowledgement for --replace-substrate-identity.
    #[arg(long, requires = "replace_substrate_identity")]
    confirm_substrate_identity_replacement: bool,

    /// Installed binding (`<section>/<id>`) the bundle replacement may leave
    /// pinning an artifact it removes (repeatable). A replacement that
    /// strands a binding is refused unless each one is named here, and naming
    /// one it does not strand is refused too. The binding stays installed and
    /// `ryeos node doctor` fails it until it is recomposed.
    #[arg(long = "invalidate-binding", action = clap::ArgAction::Append, value_parser = parse_binding_ref)]
    invalidate_bindings: Vec<ryeos_app::node_config::coherence::BindingRef>,

    /// An operator key you already hold, as an absolute path outside the app
    /// root to an owner-only (0600) PKCS#8 file. It becomes this node's
    /// operator, signs the init records and the first capacity issuance, and
    /// is never written into the app root; later operator commands find it
    /// through RYEOS_CLIENT_KEY or --signing-key. One key on several nodes
    /// makes a compromise of it a compromise of all of them.
    #[arg(long)]
    operator_key: Option<PathBuf>,

    /// Where the key given with --operator-key is held: `file` or
    /// `hardware_store`. The node's genesis records it as you state it, and
    /// the first grant's custody condition accepts only it. Required with
    /// --operator-key.
    #[arg(long, requires = "operator_key")]
    operator_custody: Option<String>,

    /// Another identity to hold the first grant, as
    /// `<public key file>=<custody>`: an absolute path outside the app root
    /// to the Ed25519 public key (SPKI PEM) of that identity's key, and
    /// where that key is held (`file` or `hardware_store`). Repeatable. Read
    /// only by a first initialization.
    #[arg(long = "holder", action = clap::ArgAction::Append)]
    holders: Vec<String>,

    /// Emit the exact structured initialization report.
    #[arg(long)]
    json: bool,

    /// Run the typed initialization transaction without interactive prompts.
    /// Package installers and automation should always pass this flag or
    /// `--json` instead of relying on terminal detection.
    #[arg(long, conflicts_with = "json")]
    non_interactive: bool,
}

async fn run_init_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<InitArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = args.app_root.unwrap_or_else(default_app_root);
    ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(&app_root)?;

    // Before anything is written: a host below the floor is refused by name.
    require_host_floor()?;

    let substrate_identity = match (args.substrate_image_digest, args.substrate_protocol) {
        (Some(digest), Some(protocol)) => Some(ryeos_node::SubstrateIdentity::new(
            digest,
            protocol,
            args.node_profile.clone(),
            args.host_class.clone(),
        )?),
        (None, None) => None,
        _ => unreachable!("clap enforces paired substrate identity arguments"),
    };
    // The interactive flow installs nothing on an initialised node, so an
    // unresolvable default source is its to report only if it initialises.
    let (source_dir, source_unresolved) = match resolve_bundle_source(args.source) {
        Ok(source) => (source, None),
        Err(error) => (PathBuf::new(), Some(error)),
    };
    let opts = ryeos_node::InitOptions {
        app_root,
        bind: args.bind,
        uds_path: args.uds_path,
        source_dir,
        trust_files: args.trust_files,
        node_profile: args.node_profile,
        host_class: args.host_class,
        substrate_identity,
        replace_node_policy_generation: args.replace_node_policy_generation,
        policy_carry: policy_carry_choices(&args.keep_sections, &args.reset_sections),
        replace_substrate_identity: args.replace_substrate_identity,
        confirm_substrate_identity_replacement: args.confirm_substrate_identity_replacement,
        invalidate_bindings: args.invalidate_bindings,
        skip_preflight: false,
    };

    // Init itself needs no host service: a class that will need one where this
    // init system has no adapter is only told so here.
    if let Err(error) =
        ryeos_node::preflight_host_service_adapter(&opts, lillux::host_floor::init_system())
        && format!("{error:#}").starts_with("host_service_init_unsupported")
    {
        console.warning(&crate::tty::Diagnostic::warning(
            format!(
                "{error:#}. `ryeos node host setup` and `ryeos start` refuse it with that code"
            ),
            "init goes ahead; follow the fix it names before `ryeos node host setup` or \
             `ryeos start`",
        ))?;
    }

    // A supplied operator key needs no onboarding ceremony: its identity is
    // the operator's already.
    let supplied_key = args
        .operator_key
        .as_deref()
        .map(|path| -> anyhow::Result<ryeos_node::SuppliedOperatorKey> {
            let key = ryeos_node::SuppliedOperatorKey::read(path, &opts.app_root)?;
            match args.operator_custody.as_deref() {
                Some(word) => {
                    Ok(key.with_custody(ryeos_node::init::genesis::parse_key_custody(word)?))
                }
                None => Ok(key),
            }
        })
        .transpose()?;
    let holders = args
        .holders
        .iter()
        .map(|spec| ryeos_node::init::genesis::GenesisHolderKey::read(spec, &opts.app_root))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let interactive = supplied_key.is_none()
        && holders.is_empty()
        && !args.json
        && !args.non_interactive
        && console.capabilities().interactive();
    if interactive && !crate::tty::onboarding_flow::supported_geometry() {
        anyhow::bail!(
            "interactive onboarding requires a terminal of at least 40x12; resize it or pass --non-interactive/--json explicitly"
        );
    }

    if interactive && crate::tty::onboarding_flow::supported_geometry() {
        return crate::tty::onboarding_flow::run(
            console,
            crate::tty::onboarding_flow::OnboardingOptions {
                init: opts,
                source_unresolved,
            },
        )
        .await;
    }
    if let Some(error) = source_unresolved {
        return Err(error);
    }

    let mut progress = if args.json {
        None
    } else {
        console.progress(
            crate::tty::OperationKind::Install,
            "initializing node state",
        )?
    };
    let ceremony =
        (supplied_key.is_some() || !holders.is_empty()).then(|| ryeos_node::InitOperatorCeremony {
            profile: ryeos_node::InitOperatorProfile::default(),
            entropy_contribution: None,
            supplied_key,
            holders,
        });
    let run = |observe: &mut dyn FnMut(&ryeos_node::InitProgress) -> Result<()>| match ceremony {
        Some(ceremony) => ryeos_node::run_init_with_operator_ceremony(&opts, ceremony, observe),
        None => ryeos_node::run_init_with_progress(&opts, observe),
    };
    let report = if let Some(progress) = progress.as_mut() {
        run(&mut |event| {
            let label = match event.phase {
                ryeos_node::InitPhase::PreparingLayout => "preparing node layout",
                ryeos_node::InitPhase::InitializingIdentity => "initializing operator identity",
                ryeos_node::InitPhase::PinningTrust => "pinning publisher trust",
                ryeos_node::InitPhase::DiscoveringBundles => "discovering bundle sources",
                ryeos_node::InitPhase::VerifyingBundles => "verifying bundle signatures",
                ryeos_node::InitPhase::InstallingBundles => "installing bundles",
                ryeos_node::InitPhase::InitializingVault => "initializing vault identity",
                ryeos_node::InitPhase::Finalizing => "verifying initialized state",
            };
            match (event.completed, event.total) {
                (Some(completed), Some(total)) => {
                    progress.update_determinate(label, completed, total, event.detail.as_deref())?
                }
                _ => progress.update(label, event.detail.as_deref())?,
            }
            Ok(())
        })
    } else {
        run(&mut |_| Ok(()))
    }
    .context("ryeos init failed")?;
    if let Some(progress) = progress {
        progress.finish()?;
    }
    if args.json {
        crate::tty::write_json(&report)?;
    } else {
        let mut status =
            crate::tty::StatusBanner::new(crate::tty::Tone::Good, "INITIALIZATION COMPLETE");
        status.detail = Some(format!(
            "{} bundles installed",
            report.bundles_installed.len()
        ));
        status.rows = vec![
            crate::tty::Row::key_value("app root", report.app_root.display().to_string()),
            crate::tty::Row::key_value(
                "operator",
                if report.operator_key == "supplied" {
                    format!(
                        "{} (supplied; held off the node: run operator commands with RYEOS_CLIENT_KEY)",
                        report.user_key_fingerprint
                    )
                } else {
                    report.user_key_fingerprint
                },
            ),
            crate::tty::Row::key_value("node", report.node_key_fingerprint),
            crate::tty::Row::key_value("authoring", report.authoring_key_fingerprint),
            crate::tty::Row::key_value("vault", report.vault_pubkey_fingerprint),
            crate::tty::Row::key_value("bundles", report.bundles_installed.join(", ")),
        ];
        if let Some(replacement) = &report.substrate_image_replacement {
            status.rows.push(crate::tty::Row::key_value(
                "substrate image",
                format!(
                    "{} -> {}",
                    replacement.previous_image_digest, replacement.new_image_digest
                ),
            ));
        }
        if let Some(amendment) = &report.capacity_amendment {
            status.rows.push(crate::tty::Row::key_value(
                "capacity issuance",
                if amendment.already_applied {
                    format!("policy {} already in force", amendment.policy_digest)
                } else {
                    format!("amended to policy {}", amendment.policy_digest)
                },
            ));
        }
        console.success(&status)?;
    }
    Ok(())
}

// ── ryeos setup ────────────────────────────────────────────────────

#[cfg(feature = "model-provider-setup")]
#[derive(Parser, Debug)]
#[command(
    name = "ryeos setup",
    about = "Configure a verified model provider and default model",
    no_binary_name = true
)]
struct SetupArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,
}

#[cfg(feature = "model-provider-setup")]
async fn run_setup_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<SetupArgs>(argv, console)? else {
        return Ok(());
    };
    if !console.capabilities().interactive() || !crate::tty::onboarding_flow::supported_geometry() {
        anyhow::bail!(
            "ryeos setup requires an interactive terminal of at least 40x12; use verified config and vault operations for automation"
        );
    }
    crate::tty::onboarding_flow::run_setup(console, args.app_root.unwrap_or_else(default_app_root))
        .await
}

// ── ryeos {node status,start,stop} ──────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node status",
    about = "Show local node lifecycle status",
    no_binary_name = true
)]
struct StatusArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Emit structured JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

async fn run_status_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<StatusArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = LocalLifecycleEnv::selected_app_root(args.app_root)?;
    let status = match LocalLifecycleEnv::load(Some(app_root.clone())) {
        Ok(env) => LifecycleController::from_env(env)
            .status()
            .await
            .context("ryeos node status failed")?,
        Err(config_error) => {
            // Bootstrap configuration cannot provide a trustworthy endpoint,
            // but a configured supervisor has independent root-owned failure
            // testimony. Read it only through the exact protected association;
            // never invent a direct-node endpoint or launch fallback here.
            let supervised_failure =
                match ryeos_node::supervision::InstalledService::discover_app_root(&app_root)? {
                    Some(service) => {
                        service.check_supervisor()?;
                        if service.desired_state()? == ryeos_node::supervision::DesiredState::Up {
                            service.launch_failure_status_without_config(&app_root)?
                        } else {
                            None
                        }
                    }
                    None => None,
                };
            supervised_failure
                .or_else(|| ryeos_node::status::retained_startup_failure(&app_root))
                .with_context(|| {
                    format!(
                        "node bootstrap configuration is invalid and no retained startup failure is available: {config_error:#}"
                    )
                })?
        }
    };
    let failure = status_failure(&status);
    if args.json {
        let mut document = serde_json::to_value(&status).context("encode node status")?;
        if let Some((code, _)) = failure {
            document["code"] = code.into();
        }
        crate::tty::write_json(&document)?;
    } else {
        render_lifecycle_status(console, &status)?;
    }
    match failure {
        Some((code, fix)) => Err(ReportedLocalFailure(format!("{code}: {fix}")).into()),
        None => Ok(()),
    }
}

/// The two statuses `ryeos node status` fails on, each with its stable code
/// and the step that clears it. Every other state, a starting or cleanly
/// stopped node included, is a successful report.
fn status_failure(status: &LifecycleStatus) -> Option<(&'static str, &'static str)> {
    match status {
        LifecycleStatus::NotInitialized { .. } => {
            Some(("node_not_initialized", "fix: run `ryeos init`"))
        }
        LifecycleStatus::Failed { .. } => Some((
            "daemon_start_failed",
            "fix: resolve the cause shown, then run `ryeos start`",
        )),
        LifecycleStatus::Running { .. }
        | LifecycleStatus::Stopped { .. }
        | LifecycleStatus::Starting { .. }
        | LifecycleStatus::Stale { .. }
        | LifecycleStatus::Unresponsive { .. } => None,
    }
}

// ── ryeos node offline-operation facts ──────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node offline-operation facts",
    about = "Print the node facts a signed offline-operation request is signed against",
    long_about = "Read-only. Prints every precondition fact of the node and the ledger head, and the operations this build can apply with the facts each pins. Works with the daemon stopped, so an operator can sign a request for a node that cannot start. The daemon prints the same facts in its log on every start. With --remote <name> it prints a remote's facts instead, read through this operator's running node under the delegation stored for that remote; `--json` then writes the document `sign --facts` reads.",
    no_binary_name = true
)]
struct NodeOfflineFactsArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Read the facts of the remote of this name through this operator's own
    /// node. The stored delegation for it must lend
    /// `ryeos.execute.service.offline-operations/facts`.
    #[arg(long)]
    remote: Option<String>,

    /// The key that will sign requests (PKCS#8 PEM): the facts name the
    /// authority it holds on the node, and with --remote it also
    /// authenticates the call to this operator's node. Defaults to the
    /// operator key under the app root.
    #[arg(long)]
    signing_key: Option<PathBuf>,

    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

async fn run_node_offline_operation_facts_command(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeOfflineFactsArgs>(argv, console)? else {
        return Ok(());
    };
    if let Some(remote) = &args.remote {
        return crate::lifecycle_offline_operation::run_remote_facts(
            remote,
            args.app_root,
            args.signing_key,
            args.json,
            console,
        )
        .await;
    }
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root)?.app_root;
    let facts = ryeos_node::offline_operation::read_facts(&app_root)
        .context("measure the node's offline-operation facts")?;
    // The authority the signing key holds here, so `sign --facts` signs under
    // it. Without a key to name, the facts name no signer and `sign` refuses
    // them rather than guess.
    let key_path = match args.signing_key.clone() {
        Some(path) => path,
        None => crate::transport::signing::client_signing_key_path(&app_root)?,
    };
    let signer = match lillux::crypto::load_signing_key(&key_path) {
        Ok(key) => Some(ryeos_node::offline_operation::deliver::local_signer_report(
            &app_root,
            &lillux::signature::compute_fingerprint(&key.public_key()),
        )?),
        Err(error) if args.signing_key.is_some() => {
            return Err(error)
                .with_context(|| format!("load the signing key {}", key_path.display()));
        }
        Err(_) => None,
    };
    let operations = ryeos_node::offline_operation::table::operations();
    if args.json {
        crate::tty::write_json(&serde_json::json!({
            "app_root": app_root,
            "node_fingerprint": ryeos_node::offline_operation::read_node_fingerprint(&app_root)?,
            "facts": facts,
            "signer": signer,
            "operations": operations.iter().map(|spec| serde_json::json!({
                "operation": spec.id,
                "scope": spec.scope(),
                "authority_bearing": spec.authority_bearing,
                "local_socket_only": spec.local_socket_only,
                "pins": ryeos_node::offline_operation::facts::MANDATORY_FACTS
                    .iter()
                    .chain(spec.preconditions)
                    .collect::<Vec<_>>(),
                "inputs": spec.inputs.iter().map(|slot| serde_json::json!({
                    "slot": slot.name,
                    "max_bytes": slot.max_bytes,
                    "required": slot.required,
                })).collect::<Vec<_>>(),
                "expected_result": spec.expected_result,
            })).collect::<Vec<_>>(),
        }))?;
        return Ok(());
    }
    let mut status =
        crate::tty::StatusBanner::new(crate::tty::Tone::Neutral, "OFFLINE-OPERATION FACTS");
    status.detail = Some(app_root.display().to_string());
    status.rows = facts
        .iter()
        .map(|(fact, value)| crate::tty::Row::key_value(fact.as_str(), value.clone()))
        .collect();
    console.status(&status)?;
    Ok(())
}

// ── ryeos node allow-restart ────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node allow-restart",
    about = "Clear the restart inhibition a node records when it stops itself to avoid a \
             restart loop. Resolve the cause first: `ryeos node doctor` shows it.",
    no_binary_name = true
)]
struct NodeAllowRestartArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

fn run_node_allow_restart_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeAllowRestartArgs>(argv, console)? else {
        return Ok(());
    };
    let controller = LifecycleController::from_env(local_env(args.app_root)?);
    let app_root = controller.config().app_root.clone();
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.allow-restart",
        serde_json::json!({}),
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
    )?;
    let cleared = &applied.result["cleared"];
    if args.json {
        crate::tty::write_json(&serde_json::json!({ "app_root": app_root, "cleared": cleared }))?;
        return Ok(());
    }
    let status = if cleared.is_null() {
        let mut banner =
            crate::tty::StatusBanner::new(crate::tty::Tone::Neutral, "NO RESTART INHIBITION");
        banner.detail = Some(format!("{} has nothing to clear", app_root.display()));
        banner
    } else {
        let mut banner = crate::tty::StatusBanner::new(crate::tty::Tone::Good, "RESTART ALLOWED");
        banner.detail = Some(format!(
            "cleared `{}` recorded at {}; the next start may proceed",
            crate::offline_apply::text(cleared, "reason").unwrap_or("unknown"),
            crate::offline_apply::text(cleared, "recorded_at").unwrap_or("unknown")
        ));
        banner
    };
    console.status(&status)?;
    Ok(())
}

// ── ryeos node substrate-digest ─────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node substrate-digest",
    about = "Print the identity digest of the native substrate installed in a directory: \
             `sha256:<hex>` over the `ryeosd` and `ryeos` binaries it holds. Pass it to \
             `ryeos init --substrate-image-digest` with `--substrate-protocol 1`. Needs no node.",
    no_binary_name = true
)]
struct NodeSubstrateDigestArgs {
    /// Directory holding the installed `ryeosd` and `ryeos` binaries.
    #[arg(long)]
    bin_dir: PathBuf,
}

fn run_node_substrate_digest_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeSubstrateDigestArgs>(argv, console)? else {
        return Ok(());
    };
    let digest = ryeos_node::native_substrate::native_substrate_image_digest(&args.bin_dir)?;
    crate::tty::write_raw(&digest)?;
    Ok(())
}

// ── ryeos node capacity reissue ─────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node capacity reissue",
    about = "Open the next native-capacity epoch on a stopped node. The signed policy must \
             pre-authorise operator re-issuance; the operator key signs a document naming \
             the exact account state it renews. Restart inhibition is not cleared.",
    no_binary_name = true
)]
struct NodeCapacityReissueArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Why the operator opens another epoch; recorded in the signed document
    /// and the evidence log.
    #[arg(long)]
    reason: String,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

fn run_node_capacity_reissue_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeCapacityReissueArgs>(argv, console)? else {
        return Ok(());
    };
    let controller = LifecycleController::from_env(local_env(args.app_root)?);
    let app_root = controller.config().app_root.clone();
    // The signed request carries the reason; the library signs it with the
    // operator key on this node's volume and applies it under the state lock a
    // running daemon would hold.
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.capacity.reissue",
        serde_json::to_value(ryeos_node::offline_operation::handlers::CapacityArguments {
            reason: args.reason.clone(),
        })?,
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
    )?;
    let report: ryeos_node::native_capacity::ReissueReport =
        serde_json::from_value(applied.result).context("read the re-issuance report")?;
    if args.json {
        crate::tty::write_json(&serde_json::json!({ "app_root": app_root, "reissue": report }))?;
        return Ok(());
    }
    console.status(&capacity_reissue_banner(&app_root, &report))?;
    Ok(())
}

fn capacity_reissue_banner(
    app_root: &std::path::Path,
    report: &ryeos_node::native_capacity::ReissueReport,
) -> crate::tty::StatusBanner {
    let mut banner = if report.already_applied {
        let mut banner = crate::tty::StatusBanner::new(
            crate::tty::Tone::Neutral,
            format!(
                "ALREADY RE-ISSUED: epoch {} → {}",
                report.from_epoch, report.to_epoch
            ),
        );
        banner.detail = Some(
            "the account already carries this re-issuance; nothing new was written".to_owned(),
        );
        banner
    } else {
        crate::tty::StatusBanner::new(
            crate::tty::Tone::Good,
            format!(
                "CAPACITY RE-ISSUED: epoch {} → {}",
                report.from_epoch, report.to_epoch
            ),
        )
    };
    banner.rows.push(crate::tty::Row::key_value(
        "app root",
        app_root.display().to_string(),
    ));
    banner.rows.push(crate::tty::Row::key_value(
        "document",
        report.document_digest.clone(),
    ));
    if let Some(settled) = &report.settled_incarnation {
        banner.rows.push(crate::tty::Row::key_value(
            "settled incarnation",
            settled.clone(),
        ));
    }
    if report.from_account_record {
        banner.rows.push(crate::tty::Row::text(
            "the redo anchor was torn: this epoch opened from the account record",
        ));
    }
    banner.rows.push(crate::tty::Row::text(
        "restart inhibition is not cleared; run `ryeos node allow-restart` when the cause is resolved",
    ));
    banner
}

// ── ryeos node capacity repair-account ──────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node capacity repair-account",
    about = "Re-derive a stopped node's torn native-capacity account from its sound redo \
             anchor. Refuses while a daemon holds the state lock, when the anchor is itself \
             torn, and for any account that verifies or that start repairs by itself. \
             Settles no incarnation debit and renews nothing.",
    no_binary_name = true
)]
struct NodeCapacityRepairAccountArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Why the operator repairs the account; recorded in the evidence log.
    #[arg(long)]
    reason: String,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

fn run_node_capacity_repair_account_command(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeCapacityRepairAccountArgs>(argv, console)? else {
        return Ok(());
    };
    let controller = LifecycleController::from_env(local_env(args.app_root)?);
    let app_root = controller.config().app_root.clone();
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.capacity.repair-account",
        serde_json::to_value(ryeos_node::offline_operation::handlers::CapacityArguments {
            reason: args.reason.clone(),
        })?,
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
    )?;
    let report: ryeos_node::native_capacity::RepairReport =
        serde_json::from_value(applied.result).context("read the account repair report")?;
    if args.json {
        crate::tty::write_json(&serde_json::json!({ "app_root": app_root, "repair": report }))?;
        return Ok(());
    }
    console.status(&capacity_repair_banner(&app_root, &report))?;
    Ok(())
}

fn capacity_repair_banner(
    app_root: &std::path::Path,
    report: &ryeos_node::native_capacity::RepairReport,
) -> crate::tty::StatusBanner {
    let mut banner = if report.repaired {
        crate::tty::StatusBanner::new(
            crate::tty::Tone::Good,
            format!(
                "CAPACITY ACCOUNT REPAIRED: epoch {}, debit sequence {}",
                report.epoch, report.sequence
            ),
        )
    } else {
        let mut banner = crate::tty::StatusBanner::new(
            crate::tty::Tone::Neutral,
            "ACCOUNT ALREADY CURRENT: nothing was written".to_owned(),
        );
        banner.detail = Some("the account already holds its anchor's image".to_owned());
        banner
    };
    banner.rows.push(crate::tty::Row::key_value(
        "app root",
        app_root.display().to_string(),
    ));
    if let Some(torn) = &report.torn_account_digest {
        banner
            .rows
            .push(crate::tty::Row::key_value("replaced bytes", torn.clone()));
    }
    banner.rows.push(crate::tty::Row::key_value(
        "account image",
        report.account_digest.clone(),
    ));
    banner.rows.push(crate::tty::Row::text(
        "no incarnation debit was settled and restart inhibition is not cleared; start the node",
    ));
    banner
}

// ── ryeos node capacity reanchor ────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node capacity reanchor",
    about = "Anchor a stopped node's native-capacity account at the filesystem its data \
             moved to. The operator key signs a document naming the exact prior binding \
             and the newly measured root and runtime identities; boot accepts the account \
             at the new place only through it. Refused while an incarnation debit is \
             outstanding.",
    no_binary_name = true
)]
struct NodeCapacityReanchorArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Why the operator moves the account; recorded in the signed document
    /// and the evidence log.
    #[arg(long)]
    reason: String,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

fn run_node_capacity_reanchor_command(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<NodeCapacityReanchorArgs>(argv, console)? else {
        return Ok(());
    };
    let controller = LifecycleController::from_env(local_env(args.app_root)?);
    let app_root = controller.config().app_root.clone();
    let host = crate::offline_apply::CliHost::new();
    let applied = host.apply(
        &app_root,
        "node.capacity.reanchor",
        serde_json::to_value(ryeos_node::offline_operation::handlers::CapacityArguments {
            reason: args.reason.clone(),
        })?,
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
    )?;
    let report: ryeos_node::native_capacity::ReanchorReport =
        serde_json::from_value(applied.result).context("read the re-anchor report")?;
    if args.json {
        crate::tty::write_json(&serde_json::json!({ "app_root": app_root, "reanchor": report }))?;
        return Ok(());
    }
    console.status(&capacity_reanchor_banner(&app_root, &report))?;
    Ok(())
}

fn capacity_reanchor_banner(
    app_root: &std::path::Path,
    report: &ryeos_node::native_capacity::ReanchorReport,
) -> crate::tty::StatusBanner {
    let mut banner = if report.already_applied {
        let mut banner = crate::tty::StatusBanner::new(
            crate::tty::Tone::Neutral,
            "ALREADY ANCHORED: the capacity account is recorded at this place".to_owned(),
        );
        banner.detail = Some("nothing was written".to_owned());
        banner
    } else {
        crate::tty::StatusBanner::new(
            crate::tty::Tone::Good,
            "CAPACITY RE-ANCHORED: the account is now authorised at this place".to_owned(),
        )
    };
    banner.rows.push(crate::tty::Row::key_value(
        "app root",
        app_root.display().to_string(),
    ));
    if let Some(document) = &report.document_digest {
        banner
            .rows
            .push(crate::tty::Row::key_value("document", document.clone()));
    }
    if let Some(prior) = &report.prior_binding_digest {
        banner.rows.push(crate::tty::Row::key_value(
            "replaces binding",
            prior.clone(),
        ));
    }
    banner
}

// ── ryeos node doctor ───────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node doctor",
    about = "Offline node-environment checklist: init state, lifecycle, sockets, \
             storage, installed bundles — one command answering \"why won't it start\"",
    no_binary_name = true
)]
struct NodeDoctorArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Emit the structured JSON report instead of human-readable text.
    #[arg(long)]
    json: bool,

    /// Skip the per-installed-bundle doctor pass (environment checks only).
    #[arg(long)]
    no_bundles: bool,
}

/// Node-environment doctor. Deliberately hardcoded (not descriptor-driven):
/// descriptor resolution needs verified installed bundles and a reachable
/// registry — exactly the machinery this command exists to diagnose when
/// broken. Every check degrades independently; the command itself only
/// errors when it cannot even load config.
async fn run_node_doctor_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    use ryeos_core_tools::actions::doctor::{CheckResult, FAIL, NA, OK, WARN};

    let Some(args) = parse_or_render_help::<NodeDoctorArgs>(argv, console)? else {
        return Ok(());
    };
    let controller = LifecycleController::from_env(local_env(args.app_root)?);
    let config = controller.config().clone();
    let mut checks: Vec<CheckResult> = Vec::new();

    // 1. Init state — keys, trust store, bundles dir.
    let initialized = match controller.init_state() {
        Ok(ryeos_node::InitState::Initialized) => {
            checks.push(check("init", OK, serde_json::json!({})));
            true
        }
        Ok(ryeos_node::InitState::NotInitialized { diagnostics }) => {
            checks.push(check(
                "init",
                FAIL,
                serde_json::json!({
                    "code": format!("{:?}", diagnostics.code),
                    "message": diagnostics.message,
                    "fix": "run: ryeos init",
                }),
            ));
            false
        }
        Err(e) => {
            checks.push(check(
                "init",
                FAIL,
                serde_json::json!({ "error": format!("{e:#}") }),
            ));
            false
        }
    };

    // 1b. The substrate image the node was initialized under, so an operator
    //     never has to find its digest in an install log (`node reset
    //     policy-generation` asks for it when it cannot read it back).
    if initialized {
        let verified = ryeos_node::load_verified_substrate_identity(&config.app_root);
        let detail = match verified {
            Ok(identity) => Ok((identity, true)),
            Err(_) => ryeos_node::load_recorded_substrate_identity(&config.app_root)
                .map(|identity| (identity, false)),
        };
        match detail {
            Ok((identity, true)) => checks.push(check(
                "substrate",
                OK,
                serde_json::json!({
                    "image_digest": identity.image_digest,
                    "protocol": identity.protocol,
                    "node_profile": identity.node_profile,
                    "host_class": identity.host_class,
                    "verified": true,
                }),
            )),
            Ok((identity, false)) => checks.push(check(
                "substrate",
                WARN,
                serde_json::json!({
                    "image_digest": identity.image_digest,
                    "protocol": identity.protocol,
                    "node_profile": identity.node_profile,
                    "host_class": identity.host_class,
                    "verified": false,
                    "note": "the recorded identity, not verified: the init completion does not verify on this node (see the init check and its fix)",
                }),
            )),
            Err(error) => checks.push(check(
                "substrate",
                WARN,
                serde_json::json!({ "error": format!("{error:#}") }),
            )),
        }
    }

    // 1c. The control directory. A root with only the superseded name never
    //     reaches here (the CLI refuses it at start); with both, the current
    //     one is the node's and the old one is ignored, never renamed.
    let control = ryeos_engine::control_directory::ControlDirectories::observe(&config.app_root);
    if control.both() {
        checks.push(check(
            "control_directory",
            WARN,
            serde_json::json!({
                "current": ryeos_engine::AI_DIR,
                "superseded": ryeos_engine::control_directory::SUPERSEDED_CONTROL_DIR,
                "note": "both are present; the node reads only the current one and ignores the superseded one, which ryeos never renames or removes",
            }),
        ));
    }

    // 2. Lifecycle status + binary/metadata skew (the stale-daemon detection
    //    `ryeos node status` warns about, as a first-class check).
    let mut daemon_running = false;
    let mut daemon_stale_pid: Option<u32> = None;
    let mut daemon_stale = false;
    let mut live_service_window: Option<ryeos_node::ServiceWindow> = None;
    match controller.status().await {
        Ok(LifecycleStatus::Running {
            metadata,
            service_window,
            ..
        }) => {
            daemon_running = true;
            live_service_window = service_window;
            let installed_revision = installed_ryeosd_revision();
            let skew =
                is_revision_skew(metadata.revision.as_deref(), installed_revision.as_deref())
                    || ryeosd_installed_after_daemon_started(&metadata);
            if skew {
                checks.push(check(
                    "daemon",
                    WARN,
                    serde_json::json!({
                        "state": "running",
                        "running_revision": metadata.revision,
                        "installed_revision": installed_revision,
                        "note": "the running daemon does not match the installed daemon binary",
                        "fix": "ryeos stop && ryeos start",
                    }),
                ));
            } else {
                checks.push(check(
                    "daemon",
                    OK,
                    serde_json::json!({ "state": "running", "pid": metadata.pid }),
                ));
            }
        }
        Ok(LifecycleStatus::Stopped { .. }) => {
            checks.push(check(
                "daemon",
                OK,
                serde_json::json!({ "state": "stopped" }),
            ));
        }
        Ok(LifecycleStatus::Stale {
            metadata,
            diagnostics,
        }) => {
            daemon_stale = true;
            daemon_stale_pid = metadata.pid;
            checks.push(check(
                "daemon",
                WARN,
                serde_json::json!({
                    "state": "stale",
                    "message": diagnostics.message,
                    "note": "metadata says running but the daemon is not responding",
                }),
            ));
        }
        Ok(LifecycleStatus::Unresponsive {
            metadata,
            diagnostics,
        }) => {
            checks.push(check(
                "daemon",
                WARN,
                serde_json::json!({
                    "state": "unresponsive",
                    "pid": metadata.pid,
                    "message": diagnostics.message,
                    "note": "a live socket did not provide a usable current lifecycle response; do not start a replacement",
                }),
            ));
        }
        Ok(LifecycleStatus::Starting {
            metadata, startup, ..
        }) => {
            checks.push(check(
                "daemon",
                WARN,
                serde_json::json!({
                    "state": "starting",
                    "pid": metadata.pid,
                    "started_at": metadata.started_at,
                    "phase": startup.phase,
                    "elapsed_ms": startup.elapsed_ms,
                    "progress": startup,
                    "note": "boot in progress; wait for readiness",
                }),
            ));
        }
        Ok(LifecycleStatus::Failed { metadata, startup }) => {
            checks.push(check(
                "daemon",
                FAIL,
                serde_json::json!({
                    "state": "failed",
                    "pid": metadata.pid,
                    "started_at": metadata.started_at,
                    "phase": startup.phase,
                    "elapsed_ms": startup.elapsed_ms,
                    "error": startup.error,
                    "fix": "inspect the startup error, then run: ryeos stop",
                }),
            ));
        }
        Ok(LifecycleStatus::NotInitialized { .. }) => {
            // Covered by the init check; don't double-report.
            checks.push(check(
                "daemon",
                NA,
                serde_json::json!({ "state": "not initialized" }),
            ));
        }
        Err(e) => {
            checks.push(check(
                "daemon",
                FAIL,
                serde_json::json!({ "error": format!("{e:#}") }),
            ));
        }
    }

    // 3. App-root storage: a write probe covers both permissions and a full
    //    disk — the two storage reasons a start fails. On an uninitialized
    //    node the app root may not exist yet; the init check already carries
    //    the one real fix, so don't pile misdiagnoses on top of it.
    if !initialized {
        checks.push(check(
            "storage",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    } else {
        let probe = config
            .app_root
            .join(format!(".doctor-probe-{}", std::process::id()));
        match std::fs::write(&probe, b"probe").and_then(|()| std::fs::remove_file(&probe)) {
            Ok(()) => checks.push(check(
                "storage",
                OK,
                serde_json::json!({ "app_root": config.app_root, "write_probe": "ok" }),
            )),
            Err(e) => checks.push(check(
                "storage",
                FAIL,
                serde_json::json!({
                    "app_root": config.app_root,
                    "error": format!("{e}"),
                    "note": "app root is not writable (permissions or disk full)",
                }),
            )),
        }
    }

    // What the node contains and what its host proves, as recorded and
    // signed by the daemon at its last start, beside a fresh view of the host
    // from this shell. The shell's own limits (for example locked memory)
    // can differ from the daemon's, so only the recorded report decides.
    // A node that stopped itself to avoid a restart loop refuses every start
    // until an operator clears this record.
    match ryeos_node::lifecycle_marker::read_restart_inhibition(
        &ryeos_engine::roots::RuntimeRoot::new(config.app_root.clone()).state(),
    ) {
        Ok(None) => checks.push(check("restart_inhibit", OK, serde_json::json!({}))),
        Ok(Some(record)) => checks.push(check(
            "restart_inhibit",
            FAIL,
            serde_json::json!({
                "record": record,
                "message": record.refusal(),
                "fix": "resolve the cause, then run: ryeos node allow-restart",
            }),
        )),
        Err(error) => checks.push(check(
            "restart_inhibit",
            FAIL,
            serde_json::json!({
                "error": format!("{error:#}"),
                "fix": "the record is unreadable; ryeos node allow-restart removes it",
            }),
        )),
    }

    let capability_report = if initialized {
        let (status, detail, report) = inspect_capability_report(&config.app_root);
        checks.push(check("capabilities", status, detail));
        report
    } else {
        checks.push(check(
            "capabilities",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
        None
    };

    // The native-capacity account as its anchor on disk reports it. Reading is
    // not recovery: a torn or foreign record is reported, never repaired here.
    if initialized {
        checks.push(native_capacity_check(&config.app_root));
        checks.push(service_window_check(
            daemon_running,
            live_service_window.as_ref(),
        ));
        checks.push(durable_identity_check(&config.app_root));
    } else {
        checks.push(check(
            "native_capacity",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }

    checks.push(host_floor_check(&lillux::host_floor::observe()));

    // The complete signed policy generation, compiled as the daemon compiles
    // it. A section this release newly requires is named with its cure.
    if initialized {
        checks.push(node_policy_check(&config.app_root));
    } else {
        checks.push(check(
            "node_policy",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }

    // The same read-only check as `ryeos node upgrade --dry-run`: warns with
    // the first thing the upgrade would change.
    if initialized {
        checks.push(upgrade_check(&config.app_root).await);
    } else {
        checks.push(check(
            "upgrade",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }

    // Operator sections an upgrade reset to the shipped value that the
    // operator has neither applied again nor accepted.
    if initialized {
        checks.push(unreapplied_sections_check(&config.app_root));
    } else {
        checks.push(check(
            "operator_sections_not_reapplied",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }

    // Use the same policy loader as daemon and offline execution. A disabled
    // lane warns: runs are unconfined. Enforced policy failures remain
    // fail-closed.
    if initialized {
        let policy_path = config
            .app_root
            .join(ryeos_engine::AI_DIR)
            .join("node/policies/isolation.yaml");
        match inspect_isolation_policy(&config.app_root) {
            Ok(inspection) => checks.push(check(
                "isolation",
                inspection.status,
                inspection.detail,
            )),
            Err(error) => checks.push(check(
                "isolation",
                FAIL,
                serde_json::json!({
                    "policy": policy_path,
                    "error": format!("{error:#}"),
                    "fix": "publish a complete valid `.ryeos/node/policies/` generation; then run `ryeos node doctor` again",
                }),
            )),
        }
    } else {
        checks.push(check(
            "isolation",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }
    if initialized {
        checks.push(accounting_ledger_check(&config.app_root));
        checks.push(launch_trust_admit_check(&config.app_root));
    } else {
        checks.push(check(
            "launch_trust_admit",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }
    if initialized {
        checks.push(host_access_check(&config.app_root));
    } else {
        checks.push(check(
            "host_access",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }

    // Operator key material left at an old location: init refuses it and
    // nothing reads it, so the node cannot be initialized until it is moved.
    match ryeos_node::operator_layout::check_operator_layout(&config.app_root) {
        Ok(()) => checks.push(check(
            "operator_key",
            OK,
            operator_key_location(&config.app_root),
        )),
        Err(error) => checks.push(check(
            "operator_key",
            FAIL,
            serde_json::json!({
                "code": error.code(),
                "error": error.to_string(),
                "fix": error.cure(),
            }),
        )),
    }

    // Remote pins: node-signed records under `.ryeos/node/remotes`. An unsigned
    // or edited record, or a leftover unsigned config file, is a failure with
    // the cure named.
    if initialized {
        checks.push(remote_pins_check(&config.app_root));
    } else {
        checks.push(check(
            "remote_pins",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }

    // Registry pins: node-signed records under `.ryeos/node/registries`, the
    // registries a pull by name resolves through.
    if initialized {
        checks.push(registry_pins_check(&config.app_root));
    } else {
        checks.push(check(
            "registry_pins",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }

    // Bundle-release operation records: what unfinished release runs hold
    // from GC, and any record that stops GC until it is abandoned.
    if initialized {
        checks.push(release_records_check(&config.app_root));
    } else {
        checks.push(check(
            "bundle_release_records",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }

    // Live project registrations: node-signed records under
    // `.ryeos/node/projects`. Inert until the owner+name trust cut; the rows
    // report what the cut will trust.
    if initialized {
        checks.extend(project_registration_checks(&config.app_root));
        checks.extend(trust_identity_checks(&config.app_root));
    } else {
        for name in [
            "project_registrations",
            "project_registration_declarations",
            "signer_records_refused",
            "unscoped_project_signers",
            "endorsements_covering_nothing",
        ] {
            checks.push(check(
                name,
                NA,
                serde_json::json!({ "note": "not initialized" }),
            ));
        }
    }

    // The wall clock the node issues external execution windows from. Always
    // reported; a node policy that requires a synchronized clock turns an
    // unsatisfied reading into a failure.
    checks.push(wall_clock_check(&config.app_root, initialized));

    // The browser-session policy: lifetimes and the capability ceiling every
    // browser session is bounded by. Live sessions exist only in a running
    // node, so their count is not available here.
    checks.push(ui_browser_sessions_check(&config.app_root, initialized));

    // Vault names the signed ceilings do not list are operator-only.
    checks.push(vault_names_without_ceiling_check(
        &config.app_root,
        initialized,
    ));

    // Grants that have lapsed, are about to, or are of a retired schema or
    // class. Reading them needs only the node key and the signed policy.
    if initialized {
        checks.push(authorized_keys_check(&config.app_root));
        checks.push(key_age_check(
            &config.app_root,
            lillux::time::unix_secs_now(),
        ));
    } else {
        checks.push(check(
            "authorized_keys",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
        checks.push(check(
            "key_age",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }

    if initialized {
        match ryeos_app::bundle_transaction::inspect_bundle_transactions(&config.app_root) {
            Ok(diagnostics) if !diagnostics.invalid.is_empty() => checks.push(check(
                "bundle_transactions",
                FAIL,
                serde_json::json!({
                    "pending": diagnostics.pending,
                    "invalid": diagnostics.invalid,
                    "note": "invalid transaction journals block fail-closed startup; inspect or remove them only after verifying bundle tree and registration state",
                }),
            )),
            Ok(diagnostics) if !diagnostics.pending.is_empty() => checks.push(check(
                "bundle_transactions",
                WARN,
                serde_json::json!({
                    "pending": diagnostics.pending,
                    "invalid": [],
                    "fix": "start the node to reconcile interrupted bundle transactions before registry loading",
                }),
            )),
            Ok(diagnostics) => checks.push(check(
                "bundle_transactions",
                OK,
                serde_json::json!({
                    "pending": diagnostics.pending,
                    "invalid": diagnostics.invalid,
                }),
            )),
            Err(error) => checks.push(check(
                "bundle_transactions",
                FAIL,
                serde_json::json!({ "error": format!("{error:#}") }),
            )),
        }
    } else {
        checks.push(check(
            "bundle_transactions",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }

    // Execution-history reset scratch: an interrupted reset leaves it. The
    // next reset settles it while the node is stopped; the warning names the
    // explicit repair for what that reset cannot attribute.
    if initialized {
        let repair = ryeos_app::execution_history_reset::execution_history_scratch_repair_command();
        match ryeos_app::execution_history_reset::inspect_execution_history_scratch(&config.app_root) {
            Ok(scratch) if scratch.is_empty() => {
                checks.push(check("reset_scratch", OK, serde_json::json!({})))
            }
            Ok(scratch) => checks.push(check(
                "reset_scratch",
                WARN,
                serde_json::json!({
                    "ledger": scratch.ledger,
                    "inspections": scratch.inspections,
                    "runtime": scratch.runtime,
                    "note": "an interrupted execution-history reset left scratch (or a reset is running now)",
                    "fix": format!(
                        "stop the node. To only inspect, run `ryeos node reset execution-history-scratch --dry-run`. To settle, run `ryeos node reset execution-history`: any reset, --dry-run included, settles interrupted attempts. If it refuses, run `{repair}`, or remove by hand the foreign name the refusal names"
                    ),
                }),
            )),
            Err(error) => checks.push(check(
                "reset_scratch",
                WARN,
                serde_json::json!({
                    "error": format!("{error:#}"),
                    "fix": format!("if the next execution-history reset refuses, run `{repair}`"),
                }),
            )),
        }
    } else {
        checks.push(check(
            "reset_scratch",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }

    // Schedules pinned to a grant generation that no longer holds refuse
    // their next fire and pause; report them before that happens.
    #[cfg(feature = "scheduling")]
    checks.push(schedule_authority_check(&config.app_root, initialized));

    // Process quarantine: recovery holds an attached identity it cannot prove
    // gone. The daemon mirrors its runtime rows into a report after each
    // recovery pass; the rows stay the authority.
    if initialized {
        checks.push(process_quarantine_check(&config.app_root));
        checks.push(stranded_job_scopes_check(&config.app_root));
        checks.push(detached_birth_refusal_check(&config.app_root));
        checks.push(crate::doctor_restart_skipped::check(&config.app_root));
        checks.push(sync_apply_quarantine_check(&config.app_root));
        checks.push(stale_publication_check(&config.app_root));
        checks.push(node_journal_check(&config.app_root));
    } else {
        checks.push(check(
            "node_journal",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
        checks.push(check(
            "stale_publication",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
        checks.push(check(
            "process_quarantine",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
        checks.push(check(
            "stranded_job_scopes",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
        checks.push(check(
            "sync_apply_quarantine",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }

    // Host-wide: native services of nodes whose app root is gone. Read-only
    // enumeration of administrator-owned records; nothing is retired here.
    checks.push(host_service_manager_check(lillux::host_service_manager()));
    checks.push(host_services_check(ryeos_node::supervision::host_services()));
    // The node's own constrained publisher service, beside it, when declared.
    if let Some(row) = bundle_publisher_service_check(&config.app_root) {
        checks.push(row);
    }

    // 4. Socket bindability — only meaningful when nothing should be holding
    //    them. A running daemon holding both is the healthy case; a STALE
    //    daemon (metadata present, not responding) may be hung-but-alive and
    //    still holding both, so a bind failure there must NOT prescribe
    //    deleting the socket file out from under it.
    if daemon_running {
        checks.push(check(
            "sockets",
            OK,
            serde_json::json!({ "note": "held by the running daemon" }),
        ));
    } else if daemon_stale {
        checks.push(check(
            "sockets",
            NA,
            serde_json::json!({
                "note": format!(
                    "daemon state is stale — a hung daemon{} may still hold the \
                     sockets; run `ryeos stop` (or kill the pid) and re-run doctor",
                    daemon_stale_pid
                        .map(|p| format!(" (recorded pid {p})"))
                        .unwrap_or_default()
                ),
            }),
        ));
    } else if !initialized {
        checks.push(check(
            "sockets",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    } else {
        let mut detail = serde_json::Map::new();
        let mut status = OK;
        match std::net::TcpListener::bind(config.bind) {
            Ok(l) => {
                drop(l);
                detail.insert(
                    "tcp".into(),
                    serde_json::json!({ "bind": config.bind.to_string(), "status": "bindable" }),
                );
            }
            Err(e) => {
                status = FAIL;
                detail.insert(
                    "tcp".into(),
                    serde_json::json!({
                        "bind": config.bind.to_string(),
                        "error": format!("{e}"),
                        "note": "another process holds the port",
                    }),
                );
            }
        }
        match std::os::unix::net::UnixListener::bind(&config.uds_path) {
            Ok(l) => {
                drop(l);
                // Binding created the socket file; remove the probe artifact.
                let _ = std::fs::remove_file(&config.uds_path);
                detail.insert(
                    "uds".into(),
                    serde_json::json!({ "path": config.uds_path, "status": "bindable" }),
                );
            }
            Err(e) => {
                status = FAIL;
                detail.insert("uds".into(), serde_json::json!({
                    "path": config.uds_path,
                    "error": format!("{e}"),
                    "note": "with no daemon running this is usually a stale socket file — remove it",
                }));
            }
        }
        // The callback-only socket sandboxed tools are handed; a node cannot
        // start unless this one binds too.
        let runtime_uds_path = config.runtime_uds_path();
        if !lillux::local_ipc::local_endpoint_path_addressable(&runtime_uds_path) {
            status = FAIL;
            detail.insert("uds_runtime".into(), serde_json::json!({
                "path": runtime_uds_path,
                "error": "path exceeds the local socket length limit",
                "note": "configure a shorter uds_path; the callback socket is the control socket's name plus `-runtime`",
            }));
        } else {
            match std::os::unix::net::UnixListener::bind(&runtime_uds_path) {
                Ok(l) => {
                    drop(l);
                    let _ = std::fs::remove_file(&runtime_uds_path);
                    detail.insert(
                        "uds_runtime".into(),
                        serde_json::json!({ "path": runtime_uds_path, "status": "bindable" }),
                    );
                }
                Err(e) => {
                    status = FAIL;
                    detail.insert("uds_runtime".into(), serde_json::json!({
                        "path": runtime_uds_path,
                        "error": format!("{e}"),
                        "note": "with no daemon running this is usually a stale socket file — remove it",
                    }));
                }
            }
        }
        checks.push(check("sockets", status, serde_json::Value::Object(detail)));
    }

    checks.push(quarantine_leftovers_check(
        &config.app_root,
        &config.app_root.join(".ryeos").join("state"),
    ));

    // Held external capacity and credential-profile locks, as the running
    // daemon sees them.
    if daemon_running {
        checks.extend(crate::doctor_external_status::checks(&config.app_root).await);
    } else {
        checks.extend(crate::doctor_external_status::not_checked(
            "these rows ask the running daemon, and the node is not running",
            initialized.then_some("start the node: ryeos start"),
        ));
    }

    // Public-page routes the running node left out at its start.
    if daemon_running {
        checks.push(crate::doctor_public_routes::check(&config.app_root).await);
    } else {
        checks.push(crate::doctor_public_routes::not_checked(
            "this row asks the running daemon, and the node is not running",
            initialized.then_some("start the node: ryeos start"),
        ));
    }

    // Project-product content bindings that can no longer be used.
    if daemon_running {
        checks.push(crate::doctor_external_bindings::check(&config.app_root).await);
    } else {
        checks.push(crate::doctor_external_bindings::not_checked(
            "this row asks the running daemon, and the node is not running",
            initialized.then_some("start the node: ryeos start"),
        ));
    }

    // Recorded graph nodes that never replay, as the running daemon reads them
    // from the graph runs' node receipts.
    if daemon_running {
        checks.push(crate::doctor_graph_replay::check(&config.app_root).await);
    } else {
        checks.push(crate::doctor_graph_replay::not_checked(
            "this row asks the running daemon, and the node is not running",
            initialized.then_some("start the node: ryeos start"),
        ));
    }

    // What installed runtimes and workers declare they record, as the running
    // daemon lists it. A declaration is information, not a guarantee.
    if daemon_running {
        checks.push(crate::doctor_recording_depths::check(&config.app_root).await);
    } else {
        checks.push(crate::doctor_recording_depths::not_checked(
            "this row asks the running daemon, and the node is not running",
            initialized.then_some("start the node: ryeos start"),
        ));
    }

    // The shipped idle-outbound allowed set, read from the installed core
    // bundle. It is printed, never measured here.
    checks.push(if initialized {
        crate::doctor_idle_outbound::check(&config.app_root)
    } else {
        crate::doctor_idle_outbound::not_checked("the node is not initialized")
    });

    // Whether a finite spend limit can run on the default (`general`) route.
    #[cfg(feature = "model-provider-setup")]
    checks.push(if initialized {
        crate::doctor_spend_route::check(&config.app_root)
    } else {
        crate::doctor_spend_route::not_checked(
            "this row reads the node's verified routing, and the node is not initialized",
        )
    });

    // 5. Verified node config + per-bundle doctor. Requires init; degrades to
    //    n/a rather than piling failures onto an uninitialized node.
    if initialized {
        let isolation =
            ryeos_node_runtime::engine_init::load_locked_registered_isolation(&config.app_root)
                .map_err(|error| error.to_string());
        let snapshot = match &isolation {
            Ok(runtime) => crate::node_descriptors::load_verified_snapshot_with_trust(
                &config.app_root,
                runtime
                    .registered_generation_node_trust()
                    .expect("locked isolation runtime retains node trust"),
            ),
            Err(error) => Err(anyhow::anyhow!(error.clone())),
        };
        match snapshot {
            Ok(snapshot) => {
                let roots: Vec<PathBuf> = snapshot.bundles.iter().map(|b| b.path.clone()).collect();
                checks.push(check(
                    "node_config",
                    OK,
                    serde_json::json!({ "bundles": roots.len() }),
                ));
                checks.push(external_bindings_check(
                    &config.app_root,
                    isolation
                        .as_ref()
                        .ok()
                        .and_then(|runtime| runtime.registered_generation_node_trust()),
                    &snapshot,
                ));
                checks.push(remote_content_testimonies_check(&config.app_root));
                checks.extend(bundle_state_checks(
                    &config.app_root,
                    &snapshot
                        .bundles
                        .iter()
                        .map(|record| record.name.clone())
                        .collect::<std::collections::BTreeSet<_>>(),
                    isolation.as_ref().ok().map(|runtime| {
                        runtime.mode() == ryeos_engine::isolation::IsolationMode::Enforce
                    }),
                ));
                checks.extend(snapshot.bundles.iter().filter_map(lane_marker_check));
                if let Ok(trust) =
                    ryeos_engine::trust::TrustStore::load_node_registry(&config.app_root)
                    && let Ok((_, skipped)) =
                        (ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
                            app_root: &config.app_root,
                            trust_store: &trust,
                        })
                        .load_bundle_section_reporting_skipped()
                {
                    checks.extend(skipped.iter().map(skipped_lane_check));
                }
                if !args.no_bundles {
                    for record in &snapshot.bundles {
                        // Skip import dry-runs, but parser-backed verification
                        // still uses the node's immutable isolation snapshot.
                        let report = ryeos_core_tools::actions::doctor::run_doctor(
                            Err("node doctor runs static checks only"),
                            isolation
                                .as_ref()
                                .map(std::sync::Arc::clone)
                                .map_err(String::as_str),
                            &record.path,
                            &roots,
                            &config.app_root,
                        );
                        checks.push(check(
                            &format!("bundle:{}", record.name),
                            if report.ok { OK } else { FAIL },
                            serde_json::json!({
                                "path": record.path,
                                "failed": report
                                    .checks
                                    .iter()
                                    .filter(|c| c.status == FAIL)
                                    .map(|c| serde_json::json!({ "check": c.name, "detail": c.detail }))
                                    .collect::<Vec<_>>(),
                            }),
                        ));
                    }
                }
            }
            Err(e) => {
                let mut detail = serde_json::json!({
                    "error": format!("{e:#}"),
                    "note": "installed bundle registrations failed verification",
                });
                // A binding in a schema this node no longer admits is named
                // with the step that clears it.
                if let Some(refusal) = e.chain().find_map(|cause| {
                    cause.downcast_ref::<ryeos_app::node_config::coherence::BindingSchemaUnsupported>()
                }) {
                    detail["code"] = serde_json::json!(refusal.code());
                    detail["note"] = serde_json::json!(refusal.to_string());
                    detail["fix"] = serde_json::json!(refusal.fix());
                }
                checks.push(check("node_config", FAIL, detail));
            }
        }
    } else {
        checks.push(check(
            "node_config",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        ));
    }

    let ok = checks.iter().all(|c| c.status != FAIL);
    let report = serde_json::json!({
        "app_root": config.app_root,
        "ok": ok,
        "checks": checks
            .iter()
            .map(|c| serde_json::json!({ "name": c.name, "status": c.status, "detail": c.detail }))
            .collect::<Vec<_>>(),
    });

    if args.json {
        crate::tty::write_json(&report)?;
    } else {
        let mut section = crate::tty::Section::named("checks");
        for c in &checks {
            let tone = match c.status.as_str() {
                s if s == OK => crate::tty::Tone::Good,
                s if s == FAIL => crate::tty::Tone::Danger,
                s if s == WARN => crate::tty::Tone::Warn,
                _ => crate::tty::Tone::Neutral,
            };
            section
                .rows
                .push(crate::tty::Row::key_value(&c.name, &c.status).with_tone(tone));
            if c.name == "capabilities" {
                continue;
            }
            if c.status != OK || c.name == "isolation" {
                section.rows.push(
                    crate::tty::Row::text(format!("{}: {}", c.name, c.detail))
                        .with_tone(crate::tty::Tone::Muted),
                );
            }
            if c.status != OK
                && let Some(fix) = c.detail["fix"].as_str()
            {
                section
                    .rows
                    .push(crate::tty::Row::text(format!("next  {fix}")));
            }
            if c.name == "remote_content_testimonies" {
                for finding in c.detail["findings"].as_array().into_iter().flatten() {
                    if finding["code"] == "ok" {
                        continue;
                    }
                    section.rows.push(
                        crate::tty::Row::text(format!(
                            "{} {} {}: {}",
                            finding["code"].as_str().unwrap_or_default(),
                            finding["lane"].as_str().unwrap_or_default(),
                            finding["coordinate_id"].as_str().unwrap_or_default(),
                            finding["fix"].as_str().unwrap_or_default(),
                        ))
                        .with_tone(crate::tty::Tone::Muted),
                    );
                }
            }
            if c.name == "external_bindings" {
                for finding in c.detail["findings"].as_array().into_iter().flatten() {
                    section.rows.push(
                        crate::tty::Row::text(format!(
                            "{} {}/{} {}: {}",
                            finding["code"].as_str().unwrap_or_default(),
                            finding["binding"]["section"].as_str().unwrap_or_default(),
                            finding["binding"]["id"].as_str().unwrap_or_default(),
                            finding["field"].as_str().unwrap_or_default(),
                            finding["fix"].as_str().unwrap_or_default(),
                        ))
                        .with_tone(crate::tty::Tone::Muted),
                    );
                }
            }
        }
        let mut document =
            crate::tty::Document::titled(format!("NODE DOCTOR — {}", config.app_root.display()));
        document.sections.push(section);
        document.sections.push(capability_section(
            capability_report.as_ref(),
            checks.iter().find(|c| c.name == "capabilities"),
        ));
        console.document(&document)?;
        if ok {
            let mut summary =
                crate::tty::StatusBanner::new(crate::tty::Tone::Good, "DOCTOR PASSED");
            summary.detail = Some(format!("{} checks", checks.len()));
            console.status(&summary)?;
        } else {
            let mut summary =
                crate::tty::StatusBanner::new(crate::tty::Tone::Danger, "DOCTOR FAILED");
            summary.detail = Some(format!("{} checks", checks.len()));
            summary.rows.push(crate::tty::Row::text(
                "rerun with --json for the complete structured report",
            ));
            console.status(&summary)?;
        }
    }
    if ok {
        Ok(())
    } else {
        Err(ReportedLocalFailure("node doctor found failing checks".to_string()).into())
    }
}

/// Doctor row for pin coherence: every pin of every installed external
/// execution and runtime snapshot binding compared with the installed signed
/// bundles and the node vault, read only. FAIL names each pin the next fresh
/// operation through that binding would refuse; WARN names pins it could not
/// decide (an unreadable vault).
fn external_bindings_check(
    app_root: &std::path::Path,
    trust: Option<&ryeos_engine::trust::TrustStore>,
    snapshot: &ryeos_app::node_config::NodeConfigSnapshot,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, NA, OK, WARN};
    let stale = ryeos_app::node_config::coherence::stale_binding_report(snapshot);
    if snapshot.external_execution.is_empty()
        && snapshot.runtime_snapshot_production.is_empty()
        && snapshot.runtime_snapshot_qualification.is_empty()
        && stale.is_empty()
    {
        return check(
            "external_bindings",
            NA,
            serde_json::json!({
                "note": "no external execution or runtime snapshot binding is installed",
            }),
        );
    }
    let Some(trust) = trust else {
        return check(
            "external_bindings",
            FAIL,
            serde_json::json!({
                "error": "the locked isolation runtime retains no node trust",
                "stale_bindings": stale,
            }),
        );
    };
    match ryeos_app::node_config::coherence::inspect_installed_binding_coherence(
        app_root, trust, snapshot,
    ) {
        Ok(report) => {
            let status = if report.has_failures() || !stale.is_empty() {
                FAIL
            } else if report.has_warnings() {
                WARN
            } else {
                OK
            };
            check(
                "external_bindings",
                status,
                serde_json::json!({
                    "bindings": report.bindings,
                    "findings": report.findings,
                    "not_checked": report.not_checked,
                    "stale_bindings": stale,
                }),
            )
        }
        Err(error) => check(
            "external_bindings",
            FAIL,
            serde_json::json!({
                "error": format!("{error:#}"),
                "note": "the installed bundles' artifacts could not be inventoried",
                "stale_bindings": stale,
            }),
        ),
    }
}

/// Doctor row for accepted remote content testimonies, read offline from
/// this node's signed heads: for each content-lane acceptance, whether this
/// node holds an activation of exactly the content the origin qualified. WARN
/// names each testimony a launch or candidate-program emission would refuse
/// (`no_local_activation`, `local_activation_differs`) and every acceptance of
/// either lane recorded under a superseded schema (`acceptance_superseded`),
/// each with its fix. Advisory only: it never fails the doctor.
fn remote_content_testimonies_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{NA, OK, WARN};
    match ryeos_app::operator_external_content::remote_testimony_inspection::inspect_remote_content_testimonies(app_root) {
        Ok(report) if report.findings.is_empty() => check(
            "remote_content_testimonies",
            NA,
            serde_json::json!({ "note": "no remote content testimony is accepted on this node" }),
        ),
        Ok(report) => check(
            "remote_content_testimonies",
            if report.has_warnings() { WARN } else { OK },
            serde_json::json!({ "findings": report.findings }),
        ),
        Err(error) => check(
            "remote_content_testimonies",
            WARN,
            serde_json::json!({
                "error": format!("{error:#}"),
                "note": "accepted remote testimonies could not be inspected",
            }),
        ),
    }
}

/// Doctor row for files a process left under Lillux's quarantine name. In the
/// pending-transition directory and under `.ryeos/node` a leftover that records
/// its original name is settled at the next start and only warns; a plain one
/// refuses the start and fails the row. Anywhere else under the app root or the
/// runtime state dir (thread runtime tree, file cache, GC cache) nothing
/// settles it, so each is listed with its path as debris and warns.
fn quarantine_leftovers_check(
    app_root: &std::path::Path,
    runtime_state_dir: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, OK, WARN};
    let node_root = app_root.join(".ryeos").join("node");
    let pending_root = runtime_state_dir
        .join("recovery")
        .join("thread-projection")
        .join("pending");
    let settled_roots = [node_root, pending_root];
    // Every leftover under the app root and the runtime state dir, deduplicated
    // by path (the state dir sits inside the app root).
    let mut found: std::collections::BTreeMap<std::path::PathBuf, bool> =
        std::collections::BTreeMap::new();
    let mut walk_errors: Vec<(bool, String)> = Vec::new();
    let mut scan = |root: &std::path::Path, required: bool| {
        let listed = lillux::PinnedDirectory::open(root).and_then(|directory| match directory {
            Some(directory) => directory.quarantine_leftovers_tree(),
            None => Ok(Vec::new()),
        });
        match listed {
            Ok(list) => {
                for (path, leftover) in list {
                    found.insert(path, leftover.original().is_some());
                }
            }
            Err(error) => walk_errors.push((required, format!("{}: {error:#}", root.display()))),
        }
    };
    for root in &settled_roots {
        scan(root, true);
    }
    scan(app_root, false);
    scan(runtime_state_dir, false);
    let mut settle = Vec::new();
    let mut plain_form = Vec::new();
    let mut debris = Vec::new();
    for (path, recorded) in &found {
        let text = path.display().to_string();
        if settled_roots.iter().any(|root| path.starts_with(root)) {
            if *recorded {
                settle.push(text);
            } else {
                plain_form.push(text);
            }
        } else {
            debris.push(text);
        }
    }
    let required_errors: Vec<&String> = walk_errors
        .iter()
        .filter(|(required, _)| *required)
        .map(|(_, text)| text)
        .collect();
    let other_errors: Vec<&String> = walk_errors
        .iter()
        .filter(|(required, _)| !*required)
        .map(|(_, text)| text)
        .collect();
    let status = if !plain_form.is_empty() || !required_errors.is_empty() {
        FAIL
    } else if !settle.is_empty() || !debris.is_empty() || !other_errors.is_empty() {
        WARN
    } else {
        OK
    };
    check(
        "quarantine_leftovers",
        status,
        serde_json::json!({
            "settled_at_next_start": settle,
            "plain_refuse_start": plain_form,
            "debris_not_settled": debris,
            "errors": required_errors,
            "listing_incomplete": other_errors,
            "fix": "a settled leftover needs nothing; for a plain one, or debris outside the settled directories, inspect it, rename it back to its original name or delete it",
        }),
    )
}

/// Doctor row for the node-signed authorized-key grants: which have lapsed,
/// which lapse within the policy's warning window, and which are of a retired
/// schema or class or cannot be read. Stale and unreadable grants fail the row
/// because they keep the daemon from starting; lapsed and expiring grants warn.
fn authorized_keys_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, OK, WARN};
    let inspect = || -> Result<_> {
        let root = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf());
        let node = ryeos_node_runtime::identity::NodeIdentity::load(&root.node_signing_key_path())?;
        let warn_before_secs =
            ryeos_core_tools::actions::hosted_policy::load_authorization_policy(app_root)?
                .warn_before_secs;
        let inspections = ryeos_node_runtime::identity::inspect_authorized_keys(
            &root.authorized_keys_dir(),
            &node,
        )?;
        let tombstones = ryeos_node_runtime::grant_revocation::inspect_tombstones(
            &ryeos_node_runtime::grant_revocation::revocations_dir(&root.authorized_keys_dir()),
            &node,
        )?;
        let operator =
            ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(app_root)
                .ok()
                .map(|operator| operator.fingerprint().to_owned());
        Ok((inspections, tombstones, warn_before_secs, operator))
    };
    match inspect() {
        Ok((inspections, tombstones, warn_before_secs, operator)) => {
            let no_admitted_operator =
                operator_grant_revoked(&inspections, &tombstones, operator.as_deref());
            let mut report = grant_report(
                &inspections,
                warn_before_secs,
                lillux::time::unix_secs_now(),
            );
            report.add_tombstones(&tombstones);
            let status = if no_admitted_operator
                || !report.stale.is_empty()
                || !report.invalid.is_empty()
                || !report.invalid_tombstones.is_empty()
            {
                FAIL
            } else if !report.expired.is_empty()
                || !report.expiring.is_empty()
                || !report.revoked_on_disk.is_empty()
                || !report.wildcard_holders.is_empty()
            {
                WARN
            } else {
                OK
            };
            let mut detail = report.into_detail();
            if no_admitted_operator {
                detail["no_admitted_operator"] = serde_json::json!(
                    "the configured operator's grant has been revoked: no admitted operator key \
                     remains on this node until the operator key is rotated or the node is \
                     initialised again"
                );
            }
            check("authorized_keys", status, detail)
        }
        Err(error) => check(
            "authorized_keys",
            FAIL,
            serde_json::json!({ "error": format!("{error:#}") }),
        ),
    }
}

/// True when the configured operator holds no current grant and a sound
/// tombstone names its fingerprint: its grant was revoked, so no admitted
/// operator key remains. A node with no operator grant and no tombstone is
/// a different fault, reported elsewhere.
fn operator_grant_revoked(
    inspections: &[ryeos_node_runtime::identity::GrantFileInspection],
    tombstones: &[ryeos_node_runtime::grant_revocation::TombstoneInspection],
    operator: Option<&str>,
) -> bool {
    use ryeos_node_runtime::grant_revocation::TombstoneState;
    use ryeos_node_runtime::identity::GrantFileState;
    let Some(operator) = operator else {
        return false;
    };
    let current = inspections.iter().any(|entry| {
        matches!(&entry.state, GrantFileState::Current(grant) if grant.fingerprint == operator)
    });
    let revoked = tombstones.iter().any(|entry| {
        matches!(&entry.state, TombstoneState::Sound(tombstone) if tombstone.fingerprint == operator)
    });
    !current && revoked
}

/// Doctor row for key age: the node, operator, authoring and publisher keys,
/// each with the time it entered service and its age in days. Age is a
/// report, never a failure. The row warns when the node has no active
/// operator or authoring key, because `ryeos init` creates both.
/// Where the node's operator key lives: on the node's volume, or held off it
/// (supplied at init), with the stated limit of a key that drives several
/// nodes. Read from the node's public operator identity; never the key.
fn operator_key_location(app_root: &Path) -> serde_json::Value {
    let on_volume = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf())
        .operator_signing_key_path()
        .is_file();
    let fingerprint = ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(app_root)
        .ok()
        .map(|operator| operator.fingerprint().to_owned());
    match (fingerprint, on_volume) {
        (None, _) => serde_json::json!({}),
        (Some(fingerprint), true) => serde_json::json!({
            "operator": fingerprint,
            "location": "on the node's volume",
        }),
        (Some(fingerprint), false) => serde_json::json!({
            "operator": fingerprint,
            "location": "held off the node (supplied at init); run operator commands with RYEOS_CLIENT_KEY",
            "limit": "if this key is the operator of other nodes too, a compromise of it is a compromise of every one of them; until fleet rotation exists, answer a compromise by re-initialising each node under a new key",
        }),
    }
}

fn key_age_check(
    app_root: &std::path::Path,
    now_unix: u64,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, OK, WARN};
    match ryeos_node::key_rotation::key_ages(app_root, now_unix) {
        Ok(keys) => {
            let has_active = |role: &str| {
                keys.iter()
                    .any(|key| key.role == role && key.status == "active")
            };
            let mut missing = Vec::new();
            for role in ["operator", "authoring"] {
                if !has_active(role) {
                    missing.push(serde_json::json!({
                        "role": role,
                        "fix": "run `ryeos init` on the stopped node to create and pin the key",
                    }));
                }
            }
            let status = if missing.is_empty() { OK } else { WARN };
            check(
                "key_age",
                status,
                serde_json::json!({
                    "keys": keys,
                    "missing": missing,
                    "note": "age is reported, not judged: no signed policy sets a rotation threshold",
                    "rotate": {
                        "operator": "ryeos node operator rotate",
                        "authoring": "ryeos node authoring rotate",
                        "node": "not rotatable: the node key is the root of every node document",
                    },
                }),
            )
        }
        Err(error) => check(
            "key_age",
            FAIL,
            serde_json::json!({ "error": format!("{error:#}") }),
        ),
    }
}

/// The doctor's reading of every grant file at one instant.
#[derive(Debug, Default)]
struct GrantReport {
    grants: usize,
    expired: Vec<serde_json::Value>,
    expiring: Vec<serde_json::Value>,
    stale: Vec<serde_json::Value>,
    invalid: Vec<serde_json::Value>,
    /// Grant files whose digest has a revocation tombstone: refused, but the
    /// file is still on disk.
    revoked_on_disk: Vec<serde_json::Value>,
    /// Revocation tombstones that are unsigned, tampered, signed by another
    /// key or malformed: the ledger cannot be trusted.
    invalid_tombstones: Vec<serde_json::Value>,
    tombstones: usize,
    /// Every readable grant: who it names, where it came from and who asked
    /// for it. Identity is the fingerprint; the label is display only.
    inventory: Vec<serde_json::Value>,
    /// Grants other than the configured operator's that carry a wildcard
    /// scope.
    wildcard_holders: Vec<serde_json::Value>,
}

impl GrantReport {
    fn add_tombstones(
        &mut self,
        tombstones: &[ryeos_node_runtime::grant_revocation::TombstoneInspection],
    ) {
        use ryeos_node_runtime::grant_revocation::TombstoneState;
        self.tombstones = tombstones.len();
        for entry in tombstones {
            if let TombstoneState::Invalid(reason) = &entry.state {
                self.invalid_tombstones.push(serde_json::json!({
                    "tombstone": entry.name,
                    "problem": reason,
                    "fix": "the revocation ledger is node-signed evidence: restore the tombstone from a backup, or revoke the grant again with `ryeos node authorization revoke` on the stopped node",
                }));
            }
        }
    }

    fn into_detail(self) -> serde_json::Value {
        serde_json::json!({
            "grants": self.grants,
            "inventory": self.inventory,
            "wildcard_holders": self.wildcard_holders,
            "expired": self.expired,
            "expiring": self.expiring,
            "stale": self.stale,
            "invalid": self.invalid,
            "revoked_on_disk": self.revoked_on_disk,
            "tombstones": self.tombstones,
            "invalid_tombstones": self.invalid_tombstones,
        })
    }
}

fn grant_report(
    inspections: &[ryeos_node_runtime::identity::GrantFileInspection],
    warn_before_secs: u64,
    now: u64,
) -> GrantReport {
    use ryeos_node_runtime::identity::{GrantExpiry, GrantFileState};
    let mut report = GrantReport {
        grants: inspections.len(),
        ..GrantReport::default()
    };
    for inspection in inspections {
        match &inspection.state {
            GrantFileState::Current(grant) => {
                report.inventory.push(serde_json::json!({
                    "principal": ryeos_node_runtime::identity::cross_node_principal_display(
                        &grant.fingerprint,
                        grant.configured_origin_site_id.as_deref(),
                    ),
                    "class": grant.principal_class.as_str(),
                    "origin_site_id": grant.configured_origin_site_id,
                    "label": grant.label(),
                    "identity": grant.content.identity.to_string(),
                    "scope_count": grant.content.capabilities.len(),
                    "roles": grant.content.roles,
                    "authorized_by": {
                        "principal": grant.authorized_by.principal,
                        "request_digest": grant.authorized_by.request_digest,
                    },
                }));
                let is_operator = grant.principal_class
                    == ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient
                    && grant.expires_at == GrantExpiry::None;
                if !is_operator
                    && grant
                        .content
                        .capability_names()
                        .iter()
                        .any(|scope| scope.contains('*'))
                {
                    report.wildcard_holders.push(serde_json::json!({
                        "fingerprint": grant.fingerprint,
                        "class": grant.principal_class.as_str(),
                        "label": grant.label(),
                        "fix": format!(
                            "re-authorize the key with an enumerated scope list: `ryeos authorize-key` for {} without a wildcard",
                            grant.fingerprint
                        ),
                    }));
                }
                let GrantExpiry::At(expires) = grant.expires_at else {
                    continue;
                };
                let row = |fix: String| {
                    serde_json::json!({
                        "fingerprint": grant.fingerprint,
                        "class": grant.principal_class.as_str(),
                        "label": grant.label(),
                        "issued": grant.issued,
                        "expires_at": grant.expires_at.to_grant_text(),
                        "fix": fix,
                    })
                };
                let fix = format!(
                    "the principal that granted it or the node operator renews it: `ryeos renew-key --fingerprint {}`",
                    grant.fingerprint
                );
                if grant.expires_at.is_expired_at(now) {
                    report.expired.push(row(fix));
                } else if expires.saturating_sub(now) <= warn_before_secs {
                    report.expiring.push(row(fix));
                }
            }
            GrantFileState::Stale(error @ ryeos_node_runtime::identity::AuthorizedKeyError::Revoked { .. }) => {
                report.revoked_on_disk.push(serde_json::json!({
                    "file": inspection.name,
                    "error_code": error.code(),
                    "fix": "the grant is already refused; remove the file, or rerun `ryeos node authorization revoke` for it on the stopped node",
                }))
            }
            GrantFileState::Stale(error) => report.stale.push(serde_json::json!({
                "file": inspection.name,
                "error_code": error.code(),
                "fix": error.to_string(),
            })),
            GrantFileState::Invalid(error) => report.invalid.push(serde_json::json!({
                "file": inspection.name,
                "error": error,
            })),
        }
    }
    report
}

/// Doctor row for the app root's durable identity: whether persisted
/// identities survive the volume being re-attached under another device
/// number. Report only; a device-number identity warns, never fails.
fn durable_identity_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use lillux::IdentityStability::{AttachmentBound, ReattachStable};
    use ryeos_core_tools::actions::doctor::{FAIL, OK, WARN};
    match ryeos_node::capability_report::DurableIdentityFacts::observe(app_root) {
        Ok(facts) => {
            let (status, note) = match facts.app_root {
                ReattachStable => (
                    OK,
                    "the app root's durable identity is its filesystem's UUID-derived id: it survives the volume being re-attached under another device",
                ),
                AttachmentBound => (
                    WARN,
                    "the app root's filesystem type offers no UUID-derived id, so its durable identity is the device number and holds only while this attachment lasts; a re-attached volume needs `ryeos node capacity reanchor`",
                ),
            };
            check(
                "durable_identity",
                status,
                serde_json::json!({
                    "app_root": facts.app_root,
                    "resume_root_identity": facts.resume_root_identity,
                    "note": note,
                }),
            )
        }
        Err(error) => check(
            "durable_identity",
            FAIL,
            serde_json::json!({ "error": format!("{error:#}") }),
        ),
    }
}

/// The node's wall-clock trust against the clock requirement its signed
/// execution policy declares, if any. Reporting needs no policy: without one
/// (or without an initialized node) the row is informational.
fn wall_clock_check(
    app_root: &std::path::Path,
    initialized: bool,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, OK, WARN};
    let trust = lillux::time::wall_clock_trust();
    let requirement = if initialized {
        (|| -> Result<_> {
            let isolation =
                ryeos_node_runtime::engine_init::load_locked_registered_definition_isolation(
                    app_root,
                )?;
            let node_trust = isolation
                .registered_generation_node_trust()
                .context("retained isolation generation omitted node trust")?;
            let policy = crate::node_descriptors::load_verified_policy_snapshot_with_trust(
                app_root, node_trust,
            )?;
            Ok(policy
                .require::<ryeos_node_runtime::node_policy::sections::execution::NodeExecutionAdmissionPolicy>()?
                .external_wall_clock_requirement)
        })()
    } else {
        Ok(None)
    };
    let synced = matches!(trust, lillux::time::WallClockTrust::Synced { .. });
    match requirement {
        Ok(Some(requirement)) => match requirement.require(&trust) {
            Ok(()) => check(
                "wall_clock",
                OK,
                serde_json::json!({ "trust": trust, "requirement": requirement }),
            ),
            Err(error) => check(
                "wall_clock",
                FAIL,
                serde_json::json!({
                    "trust": trust,
                    "requirement": requirement,
                    "message": format!("{error:#}"),
                    "fix": "synchronize this host's clock, or change `external_wall_clock_requirement` in the signed execution policy",
                }),
            ),
        },
        Ok(None) if synced => check(
            "wall_clock",
            OK,
            serde_json::json!({ "trust": trust, "requirement": "none (report only)" }),
        ),
        Ok(None) => check(
            "wall_clock",
            WARN,
            serde_json::json!({
                "trust": trust,
                "requirement": "none (report only)",
                "note": "external execution windows are issued from this clock; guests tolerate a declared skew",
            }),
        ),
        Err(error) => check(
            "wall_clock",
            WARN,
            serde_json::json!({
                "trust": trust,
                "note": format!("the clock requirement could not be read: {error:#}"),
            }),
        ),
    }
}

/// Doctor row for the native-capacity account: healthy with its summary,
/// a warning with the cure when the allowance is spent and the signed policy
/// lets the operator re-issue, a failure when it does not.
/// Schedules whose pinned authorized-key grant generation is missing or
/// superseded. Each refuses its next fire and pauses itself; the owner
/// re-pins it with `ryeos scheduler reauthorize <id>`.
#[cfg(feature = "scheduling")]
fn schedule_authority_check(
    app_root: &std::path::Path,
    initialized: bool,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{NA, OK, WARN};
    if !initialized {
        return check(
            "schedule_authority",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        );
    }
    match inspect_schedule_grant_generations(app_root) {
        Ok(report) if report.is_empty() => check("schedule_authority", OK, serde_json::json!({})),
        Ok(report) => check(
            "schedule_authority",
            WARN,
            serde_json::json!({
                "superseded": report.superseded,
                "expiring": report.expiring,
                "paused_by_authority": report.paused_by_authority,
                "note": "`superseded` schedules pin a grant generation that no longer holds (revoked, lapsed or replaced): each refuses its next fire and pauses itself. `expiring` schedules pin a grant that lapses soon. `paused_by_authority` schedules were paused because their authority was withdrawn.",
                "fix": {
                    "superseded or paused": "as each schedule's owner: ryeos scheduler reauthorize --schedule-id <schedule_id>, then ryeos scheduler resume --schedule-id <schedule_id>. A revoked grant is not revived by authorizing the key again: re-register the schedule",
                    "expiring or lapsed": "as the grant's granter or the node operator: ryeos renew-key --fingerprint <grant-fingerprint>; renewal re-seals every schedule the renewed grant still covers",
                },
            }),
        ),
        Err(error) => check(
            "schedule_authority",
            WARN,
            serde_json::json!({ "error": format!("{error:#}") }),
        ),
    }
}

#[cfg(feature = "scheduling")]
fn inspect_schedule_grant_generations(
    app_root: &std::path::Path,
) -> anyhow::Result<ryeos_scheduler_service::ScheduleAuthorityReport> {
    let root = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf());
    let identity = ryeos_node_runtime::identity::NodeIdentity::load(&root.node_signing_key_path())?;
    let trust_store = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .map_err(|error| anyhow::anyhow!("load trust store: {error}"))?;
    let warn_before_secs =
        ryeos_core_tools::actions::hosted_policy::load_authorization_policy(app_root)?
            .warn_before_secs;
    ryeos_scheduler_service::schedule_authority_report(
        app_root,
        &root.authorized_keys_dir(),
        &identity,
        &trust_store,
        warn_before_secs,
        lillux::time::unix_secs_now(),
    )
}

fn process_quarantine_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{OK, WARN};
    let state_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).state();
    match ryeos_app::process_quarantine_report::read_report(&state_dir) {
        Ok(None) => check("process_quarantine", OK, serde_json::json!({})),
        Ok(Some(report)) => check(
            "process_quarantine",
            WARN,
            serde_json::json!({
                "message": format!(
                    "{} thread(s) quarantined: process group unproved",
                    report.threads.len()
                ),
                "written_at": report.written_at,
                "threads": report.threads,
                "note": "recovery cannot prove these same-boot process groups gone, so it neither clears nor signals them; each recovery pass rechecks and the record clears once the group is gone",
                "fix": "inspect the group (`ps -o pid,stat,cmd -g <pgid>`); a member stuck in uninterruptible I/O clears when that I/O completes",
            }),
        ),
        Err(error) => check(
            "process_quarantine",
            WARN,
            serde_json::json!({
                "error": format!("{error:#}"),
                "path": ryeos_app::process_quarantine_report::report_path(&state_dir),
            }),
        ),
    }
}

/// Doctor row for job scope leaves the last start-up sweep found stranded and
/// could not remove, or removed nothing because recovery was unsettled. The
/// daemon mirrors each sweep's outcome into a report.
fn stranded_job_scopes_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{NA, OK, WARN};
    let state_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).state();
    match ryeos_app::stranded_job_scopes_report::read_report(&state_dir) {
        Ok(None) => check(
            "stranded_job_scopes",
            NA,
            serde_json::json!({ "note": "no sweep report recorded" }),
        ),
        Ok(Some(report)) => {
            let removal_failed = report
                .kept
                .iter()
                .any(|leaf| leaf.reason == "removal_failed");
            if let Some(error) = report.sweep_error.as_ref() {
                check(
                    "stranded_job_scopes",
                    WARN,
                    serde_json::json!({
                        "message": "the start-up sweep could not list job scope leaves or their owners",
                        "written_at": report.written_at,
                        "error": error,
                        "fix": "read the error and the daemon log, then restart the daemon",
                    }),
                )
            } else if report.stranded_remaining.is_empty() && !removal_failed {
                check("stranded_job_scopes", OK, serde_json::json!({}))
            } else {
                check(
                    "stranded_job_scopes",
                    WARN,
                    serde_json::json!({
                        "message": format!(
                            "{} stranded job scope leaf(s) remain",
                            report.stranded_remaining.len()
                        ),
                        "written_at": report.written_at,
                        "stranded_remaining": report.stranded_remaining,
                        "kept": report.kept,
                        "fix": "restart the daemon once recovery settles every thread so the start-up sweep can remove the empty leaves; a leaf reported as removal_failed needs its error in the daemon log read first",
                    }),
                )
            }
        }
        Err(error) => check(
            "stranded_job_scopes",
            WARN,
            serde_json::json!({
                "error": format!("{error:#}"),
                "path": ryeos_app::stranded_job_scopes_report::report_path(&state_dir),
            }),
        ),
    }
}

/// Doctor row for detached reservations the node keeps because their child
/// cannot be born: each one with its operation, child and refusal code. The
/// daemon mirrors the runtime rows into a report after each recovery pass.
fn detached_birth_refusal_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{OK, WARN};
    let state_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).state();
    match ryeos_app::detached_birth_refusal_report::read_report(&state_dir) {
        Ok(None) => check("detached_birth_refusals", OK, serde_json::json!({})),
        Ok(Some(report)) => check(
            "detached_birth_refusals",
            WARN,
            serde_json::json!({
                "message": format!(
                    "{} detached reservation(s) kept with a child that cannot be born",
                    report.reservations.len()
                ),
                "written_at": report.written_at,
                "reservations": report.reservations,
                "note": "each reservation is its operation's one-child authority, so it is kept; the same operation answers with the stored code and never mints another child",
                "fix": "start the work again as a new operation once the code's cause is resolved (for the project root, register the checkout to the key that launched it)",
            }),
        ),
        Err(error) => check(
            "detached_birth_refusals",
            WARN,
            serde_json::json!({
                "error": format!("{error:#}"),
                "path": ryeos_app::detached_birth_refusal_report::report_path(&state_dir),
            }),
        ),
    }
}

/// The text naming one quarantined apply and what the operator does with it.
fn sync_apply_quarantine_line(
    entry: &ryeos_app::sync_apply_quarantine_report::SyncApplyQuarantineEntry,
) -> String {
    match entry.transaction_path.as_deref() {
        Some(path) => format!(
            "{} ({}): transaction directory {path} may hold originals that the apply moved aside and never restored; inspect it, restore them by hand if needed, then delete it",
            entry.job_id, entry.code
        ),
        None => format!(
            "{} ({}): its operation is undecodable, so no transaction directory path is known",
            entry.job_id, entry.code
        ),
    }
}

fn sync_apply_quarantine_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{OK, WARN};
    let state_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).state();
    match ryeos_app::sync_apply_quarantine_report::read_report(&state_dir) {
        Ok(None) => check("sync_apply_quarantine", OK, serde_json::json!({})),
        Ok(Some(report)) => check(
            "sync_apply_quarantine",
            WARN,
            sync_apply_quarantine_details(&report),
        ),
        Err(error) => check(
            "sync_apply_quarantine",
            WARN,
            serde_json::json!({
                "error": format!("{error:#}"),
                "path": ryeos_app::sync_apply_quarantine_report::report_path(&state_dir),
            }),
        ),
    }
}

fn sync_apply_quarantine_details(
    report: &ryeos_app::sync_apply_quarantine_report::SyncApplyQuarantineReport,
) -> serde_json::Value {
    let lines: Vec<String> = report.jobs.iter().map(sync_apply_quarantine_line).collect();
    serde_json::json!({
        "message": format!(
            "{} project snapshot apply(s) quarantined at startup: recovery could not resolve them, so the node started without them",
            report.jobs.len() as u64 + report.omitted
        ),
        "written_at": report.written_at,
        "jobs": report.jobs,
        "omitted": report.omitted,
        "details": lines,
        "note": "the apply's transaction directory is kept untouched under <project>/.ryeos/state/project-apply-transactions/<transaction id>; surfaces the apply moved aside were not restored",
        "fix": "inspect each named transaction directory; restore the originals it holds by hand if the project needs them, then remove the directory to clear this warning on the next start. A job whose operation is undecodable has no directory to inspect",
    })
}

/// The node journal must verify for the daemon to append to it: a project open
/// whose journal write fails is refused with `journal_write_failed`. Reading
/// the chain here finds a broken journal before an open does.
fn node_journal_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::WARN;
    let root = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf());
    let node = match ryeos_node_runtime::identity::NodeIdentity::load(&root.node_signing_key_path())
    {
        Ok(node) => node,
        Err(error) => {
            return check(
                "node_journal",
                WARN,
                serde_json::json!({
                    "error": format!("{error:#}"),
                    "note": "the node key is needed to verify the journal's signatures",
                }),
            );
        }
    };
    node_journal_check_with(ryeos_node::node_journal::NodeJournal::for_app_root(
        app_root, node,
    ))
}

fn node_journal_check_with(
    journal: ryeos_node::node_journal::NodeJournal,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, OK};
    match journal.load() {
        Ok(state) => {
            // The newest recorded end of a run and the cause it holds, so a
            // person reading doctor after a recovery sees why the last run
            // stopped. A journal that verified but cannot be read for it
            // reports that, not a missing cause.
            let last_stop = match journal.last_exit() {
                Ok(Some(exit)) => serde_json::json!({
                    "record": exit.record_type,
                    "sequence": exit.sequence,
                    "recorded_at": exit.recorded_at,
                    "cause": exit.cause,
                }),
                Ok(None) => serde_json::Value::Null,
                Err(error) => serde_json::json!({"error": format!("{error:#}")}),
            };
            check(
                "node_journal",
                OK,
                serde_json::json!({
                    "last_sequence": state.last_sequence,
                    "retained": state.retained,
                    "dropped_records": state.dropped_records,
                    "head": state.head,
                    "last_stop": last_stop,
                }),
            )
        }
        Err(error) => check(
            "node_journal",
            FAIL,
            serde_json::json!({
                "error": format!("{error:#}"),
                "note": "the journal does not verify, so every project open is refused with `journal_write_failed` (cause `chain_integrity`) until it is repaired",
            }),
        ),
    }
}

fn stale_publication_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{OK, WARN};
    let state_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).state();
    match ryeos_app::stale_publication_report::read_report(&state_dir) {
        Ok(None) => check("stale_publication", OK, serde_json::json!({})),
        Ok(Some(report)) => check(
            "stale_publication",
            WARN,
            serde_json::json!({
                "message": format!(
                    "{} publish_ready session(s) whose base HEAD has moved",
                    report.sessions.len()
                ),
                "written_at": report.written_at,
                "sessions": report.sessions,
                "note": "each candidate was built on a base that is no longer the project HEAD, so it can never publish; it settles to `base_superseded` (candidate kept as evidence) on the owner's next publish",
                "fix": "the owner runs the session's publish once to settle it, then starts a new session from the current HEAD to redo the work",
            }),
        ),
        Err(error) => check(
            "stale_publication",
            WARN,
            serde_json::json!({
                "error": format!("{error:#}"),
                "path": ryeos_app::stale_publication_report::report_path(&state_dir),
            }),
        ),
    }
}

type HostAccessInspection = (
    ryeos_node_runtime::node_policy::sections::host_access::NodeHostAccessPolicy,
    ryeos_engine::isolation::IsolationPolicy,
    ryeos_engine::trust::TrustStore,
    String,
);

fn inspect_host_access(app_root: &std::path::Path) -> Result<HostAccessInspection> {
    let snapshot = crate::node_descriptors::load_verified_policy_snapshot(app_root)?;
    let policy = snapshot
        .require::<ryeos_node_runtime::node_policy::sections::host_access::NodeHostAccessPolicy>()?
        .clone();
    let lane = snapshot
        .require::<ryeos_engine::isolation::IsolationPolicy>()?
        .clone();
    let trust_store = ryeos_engine::trust::TrustStore::load_node_registry(app_root)?;
    let node_key = ryeos_node_runtime::identity::node_identity_fingerprint(app_root)?;
    Ok((policy, lane, trust_store, node_key))
}

/// The operator's host-direct grants. Each one hands an item
/// operator-equivalent authority, so the row lists them all. It warns when a
/// grant allows process-group containment (a descendant that leaves the group
/// survives cancel) and fails when a grant names an unpinned signer or the
/// node's own key, which a valid generation never contains.
fn host_access_check(app_root: &std::path::Path) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::FAIL;
    let fix = HOST_ACCESS_FIX;
    let inspected = inspect_host_access(app_root);
    match inspected {
        Ok((policy, lane, trust_store, node_key)) => {
            host_access_row(&policy, &lane, &trust_store, &node_key)
        }
        Err(error) => check(
            "host_access",
            FAIL,
            serde_json::json!({ "error": format!("{error:#}"), "fix": fix }),
        ),
    }
}

/// The accounting ledger's stored format against this build, with the cure
/// when it is older, and the latest recorded reset.
fn accounting_ledger_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, OK, WARN};
    use ryeos_node::accounting_reset::DoctorSeverity;
    let runtime_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).state();
    let finding = ryeos_node::accounting_reset::doctor_finding(
        &runtime_dir,
        ryeos_app::accounting_db::ACCOUNTING_SCHEMA_VERSION,
    );
    let status = match finding.severity {
        DoctorSeverity::Ok => OK,
        DoctorSeverity::Warn => WARN,
        DoctorSeverity::Fail => FAIL,
    };
    check("accounting_ledger", status, finding.detail)
}

/// Whether the node's `launch_trust` admission is still in force. It ends by
/// itself once the node holds more than the operator's history (an admission
/// token was issued, another principal is pinned, another key holds a grant),
/// so a policy that still names classes then admits nothing.
fn launch_trust_admit_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, NA, OK};
    use ryeos_node_runtime::node_policy::sections::launch_trust::NodeLaunchTrustPolicy;
    const NOT_CHECKED: &str =
        "a second writer of the project tree leaves no node-side trace and is not checked";
    let loaded = (|| -> Result<NodeLaunchTrustPolicy> {
        let root = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf());
        let node = ryeos_node_runtime::identity::NodeIdentity::load(&root.node_signing_key_path())?;
        NodeLaunchTrustPolicy::load_offline(app_root, &node)
    })();
    let policy = match loaded {
        Ok(policy) => policy,
        Err(error) => {
            return check(
                "launch_trust_admit",
                FAIL,
                serde_json::json!({
                    "error": format!("{error:#}"),
                    "fix": "publish a complete valid `.ryeos/node/policies/` generation; then run `ryeos node doctor` again",
                }),
            );
        }
    };
    if !policy.admits_anything() {
        return check(
            "launch_trust_admit",
            NA,
            serde_json::json!({ "note": "the launch_trust policy admits nothing" }),
        );
    }
    let grants = match ryeos_node_runtime::config::Config::stored_authorized_keys_dir(app_root) {
        Ok(grants) => grants,
        Err(error) => {
            return check(
                "launch_trust_admit",
                FAIL,
                serde_json::json!({
                    "error": format!("{error:#}"),
                    "fix": "repair the node's config.yaml; the admission cannot be judged without the directory the node authenticates grants against",
                }),
            );
        }
    };
    match ryeos_node_runtime::launch_trust_admit::admit_end(app_root, &grants) {
        None => check(
            "launch_trust_admit",
            OK,
            serde_json::json!({
                "note": "the launch_trust admission is in force: the node holds only the operator's history",
                "not_checked": NOT_CHECKED,
            }),
        ),
        Some(end) => check(
            "launch_trust_admit",
            FAIL,
            serde_json::json!({
                "code": end.code(),
                "reason": end.to_string(),
                "fix": "set `admit: {}` with `ryeos node policy-apply launch_trust`",
                "not_checked": NOT_CHECKED,
            }),
        ),
    }
}

const HOST_ACCESS_FIX: &str = "ryeos node host-access grant|revoke|list (with --project to compare grants with an item's current bytes)";

/// The `host_access` doctor row for one node's grants and lane.
fn host_access_row(
    policy: &ryeos_node_runtime::node_policy::sections::host_access::NodeHostAccessPolicy,
    lane: &ryeos_engine::isolation::IsolationPolicy,
    trust_store: &ryeos_engine::trust::TrustStore,
    node_key: &str,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, OK, WARN};
    use ryeos_node_runtime::node_policy::sections::host_access::HostAccessContainment;
    let fix = HOST_ACCESS_FIX;
    let mut status = OK;
    let mut findings = Vec::new();
    let grants = policy
        .grants
        .iter()
        .map(|grant| {
            let signer = trust_store.get(&grant.signer);
            if grant.signer == node_key {
                status = FAIL;
                findings.push(format!(
                    "grant `{}` names the node's own key as signer",
                    grant.id
                ));
            } else if signer.is_none() {
                status = FAIL;
                findings.push(format!(
                    "grant `{}` names signer {}, which is not pinned",
                    grant.id, grant.signer
                ));
            } else if grant.containment == HostAccessContainment::GroupAllowed && status == OK {
                status = WARN;
            }
            if grant.containment == HostAccessContainment::GroupAllowed {
                findings.push(format!(
                    "grant `{}` allows group containment: descendants that leave the process group survive cancel",
                    grant.id
                ));
            }
            serde_json::json!({
                "id": grant.id,
                "item": grant.item,
                "signer": grant.signer,
                "signer_label": signer.and_then(|signer| signer.label.clone()),
                "source_closure": grant.source_closure,
                "runtime": grant.runtime,
                "origins": grant.origins,
                "host_env": grant.host_env,
                "containment": grant.containment,
            })
        })
        .collect::<Vec<_>>();
    check(
        "host_access",
        status,
        serde_json::json!({
            "host_class": lane.host_class,
            "host_direct": lane.host_direct,
            "grants": grants,
            "findings": findings,
            "note": "each grant runs its item on the host, unconfined, with the operator's authority",
            "fix": fix,
        }),
    )
}

fn native_capacity_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, NA, OK, WARN};
    match ryeos_node::native_capacity::inspect_capacity_account(app_root) {
        Ok(None) => check(
            "native_capacity",
            NA,
            serde_json::json!({ "note": "no capacity issuance; `ryeos init` issues it" }),
        ),
        Ok(Some(summary)) if summary.incarnations_remaining > 0 => check(
            "native_capacity",
            OK,
            serde_json::json!({ "account": summary }),
        ),
        Ok(Some(summary)) if summary.renewal.operator_reissue => check(
            "native_capacity",
            WARN,
            serde_json::json!({
                "account": summary,
                "message": "native capacity account exhausted: no incarnation remains in this epoch",
                "fix": "ryeos node capacity reissue --reason \"...\" (then ryeos node allow-restart if a restart inhibition is recorded)",
            }),
        ),
        Ok(Some(summary)) => check(
            "native_capacity",
            FAIL,
            serde_json::json!({
                "account": summary,
                "message": "native capacity account exhausted and the signed policy forbids operator re-issuance",
                "fix": "re-provision the node under a policy that pre-authorises renewal",
            }),
        ),
        Err(error)
            if error
                .downcast_ref::<ryeos_node::native_capacity::CapacityRecordTorn>()
                .is_some() =>
        {
            let torn = error
                .downcast_ref::<ryeos_node::native_capacity::CapacityRecordTorn>()
                .expect("checked by the guard");
            check(
                "native_capacity",
                FAIL,
                serde_json::json!({
                    "error": format!("{error:#}"),
                    "fix": torn.instruction(),
                }),
            )
        }
        Err(error) => check(
            "native_capacity",
            FAIL,
            serde_json::json!({
                "error": format!("{error:#}"),
                "fix": "the account or its anchor is unreadable or foreign. If the app root was moved to another filesystem, `ryeos node capacity reanchor --reason \"...\"` anchors it at the new place; otherwise re-provision the node, do not repair records by hand",
            }),
        ),
    }
}

/// The running incarnation's headroom before its planned rollover, as the
/// daemon reported it in this doctor's lifecycle status read. A driver
/// compares it with the declared needs of what it is about to run; the
/// doctor reports it and judges nothing.
fn service_window_check(
    daemon_running: bool,
    window: Option<&ryeos_node::ServiceWindow>,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{NA, OK};
    match (daemon_running, window) {
        (true, Some(window)) => check("service_window", OK, serde_json::json!(window)),
        (true, None) => check(
            "service_window",
            NA,
            serde_json::json!({
                "note": "the running node reports no native service window (no capacity issuance, or its service already ended)"
            }),
        ),
        (false, _) => check(
            "service_window",
            NA,
            serde_json::json!({
                "note": "the node is not running; the window opens when it starts",
                "fix": "ryeos start",
            }),
        ),
    }
}

/// Recorded, signed capability report plus a fresh probe-free generation
/// check. A refused floor fails the doctor; a missing or stale report warns.
fn inspect_capability_report(
    app_root: &std::path::Path,
) -> (
    &'static str,
    serde_json::Value,
    Option<ryeos_node::capability_report::SignedNodeCapabilityReport>,
) {
    use ryeos_core_tools::actions::doctor::{FAIL, OK, WARN};
    use ryeos_node::capability_report::SignedNodeCapabilityReport;

    let shell = lillux::process_control::HostFacts::observe(
        lillux_resident_quote().unwrap_or_default(),
        app_root,
    );
    let shell_view = shell.capabilities();
    let shell_json = serde_json::json!({
        "note": "observed from this shell, whose limits can differ from the daemon's",
        "provided": shell_view.provided,
        "missing": shell_view.missing,
        "host": shell,
    });
    match SignedNodeCapabilityReport::read_verified(app_root) {
        Ok(None) => (
            WARN,
            serde_json::json!({
                "note": "no capability report recorded yet; the daemon writes one at each start",
                "path": SignedNodeCapabilityReport::path(app_root),
                "shell": shell_json,
            }),
            None,
        ),
        Err(error) => (
            FAIL,
            serde_json::json!({
                "error": format!("{error:#}"),
                "path": SignedNodeCapabilityReport::path(app_root),
                "shell": shell_json,
            }),
            None,
        ),
        Ok(Some(signed)) => {
            // The report records the whole node policy generation, not the
            // isolation policy's own digest.
            let policy_generation =
                crate::node_descriptors::load_verified_policy_snapshot(app_root)
                    .ok()
                    .map(|snapshot| {
                        ryeos_node::capability_report::report_policy_generation(
                            snapshot.generation_digest(),
                        )
                    });
            let staleness = signed
                .staleness(policy_generation.as_deref())
                .map_err(|error| format!("{error:#}"));
            let status = match (&staleness, signed.report.floor.admitted) {
                (_, false) => FAIL,
                (Ok(None), true) => OK,
                (Ok(Some(_)) | Err(_), true) => WARN,
            };
            let detail = serde_json::json!({
                "path": SignedNodeCapabilityReport::path(app_root),
                "digest": signed.digest,
                "signer": signed.signer,
                "generated_at": signed.report.generated_at,
                "current": match &staleness {
                    Ok(None) => serde_json::json!(true),
                    Ok(Some(reason)) => serde_json::json!({ "stale": reason }),
                    Err(error) => serde_json::json!({ "error": error }),
                },
                "composition": signed.report.composition,
                "daemon_digest": signed.report.daemon_digest,
                "exposure": signed.report.exposure,
                "app_root_storage": app_root_storage_json(&signed.report),
                "credential_home": signed.report.credential_home,
                "in_place_roots": signed.report.in_place_roots,
                "floor": signed.report.floor,
                "provided": signed.report.provided,
                "missing": signed.report.missing,
                "capacity": signed.report.capacity,
                // The basis the report holds, as of the daemon's start: the
                // one its reservation established, or else only the plan.
                "residency_basis": match (&signed.report.established_residency, &signed.report.host.residency) {
                    (Some(proof), _) => serde_json::json!({
                        "name": proof.capability_name(),
                        "stage": "established",
                    }),
                    (None, Some(proof)) => serde_json::json!({
                        "name": proof.capability_name(),
                        "stage": "planned",
                    }),
                    (None, None) => serde_json::Value::Null,
                },
                "residency_now": residency_now(&signed.report),
                "residency_planned": signed.report.host.residency,
                "enclosure_exit": signed.report.host.enclosure_exit,
                "enclosure_exit_refusal": signed.report.host.enclosure_exit_refusal,
                "residency_established": signed.report.established_residency,
                "report": signed.report,
                "shell": shell_json,
            });
            (status, detail, Some(signed))
        }
    }
}

/// Whether the residency basis the report recorded at the daemon's start
/// still holds now, checked from this shell: a swap-absent basis ends with
/// any later `swapon`, and a swap limit can be lifted. The shell's cgroup can
/// differ from the daemon's, so a swap-limit answer describes this shell.
fn residency_now(
    report: &ryeos_node::capability_report::NodeCapabilityReport,
) -> serde_json::Value {
    let Some(proof) = report
        .established_residency
        .as_ref()
        .or(report.host.residency.as_ref())
    else {
        return serde_json::Value::Null;
    };
    match proof.confirm_swap_unreachable() {
        Ok(()) => serde_json::json!({ "holds": true, "name": proof.capability_name() }),
        Err(reason) => {
            serde_json::json!({ "holds": false, "name": proof.capability_name(), "reason": reason })
        }
    }
}

/// The app root's storage as the report recorded it, with the decision on
/// durable storage.
fn app_root_storage_json(
    report: &ryeos_node::capability_report::NodeCapabilityReport,
) -> serde_json::Value {
    use lillux::process_control::STORAGE_DURABLE_ROOT;
    serde_json::json!({
        "facts": report.host.app_root_storage,
        "decision": match (report.provided.get(STORAGE_DURABLE_ROOT), report.missing.get(STORAGE_DURABLE_ROOT)) {
            (Some(evidence), _) => serde_json::json!({ "provided": evidence }),
            (None, Some(reason)) => serde_json::json!({ "missing": reason }),
            (None, None) => serde_json::Value::Null,
        },
    })
}

/// One line for the app root's storage: the grade and basis that prove it
/// durable, or the reason nothing does.
fn app_root_storage_line(
    report: &ryeos_node::capability_report::NodeCapabilityReport,
) -> (String, crate::tty::Tone) {
    use lillux::process_control::STORAGE_DURABLE_ROOT;
    match (
        report.provided.get(STORAGE_DURABLE_ROOT),
        report.missing.get(STORAGE_DURABLE_ROOT),
    ) {
        (Some(evidence), _) => (
            format!("durable ({}): {}", evidence.source.as_str(), evidence.basis),
            crate::tty::Tone::Muted,
        ),
        (None, Some(reason)) => (format!("not durable: {reason}"), crate::tty::Tone::Warn),
        (None, None) => ("not decided".to_owned(), crate::tty::Tone::Warn),
    }
}

/// One line for an import root declared for use in place: the grade and basis
/// that prove this process cannot alter its bytes, or the reason it is
/// refused.
fn in_place_root_line(
    root: &ryeos_node_runtime::in_place_roots::InPlaceRootReport,
) -> (String, crate::tty::Tone) {
    match (&root.refusal, &root.proof) {
        (None, Some(evidence)) => (
            format!(
                "immutable ({} by {}): {}",
                evidence.source.as_str(),
                evidence.provider,
                evidence.basis
            ),
            crate::tty::Tone::Muted,
        ),
        (Some(refusal), _) => (
            format!("not usable, objects held there are refused: {refusal}"),
            crate::tty::Tone::Warn,
        ),
        (None, None) => ("not decided".to_owned(), crate::tty::Tone::Warn),
    }
}

/// One line for a named report entry: the grade, provider and basis that
/// prove it, or the reason nothing does.
fn decision_line(
    report: &ryeos_node::capability_report::NodeCapabilityReport,
    name: &str,
) -> (String, crate::tty::Tone) {
    match (report.provided.get(name), report.missing.get(name)) {
        (Some(evidence), _) => (
            format!(
                "{name} ({} by {}): {}",
                evidence.source.as_str(),
                evidence.provider,
                evidence.basis
            ),
            crate::tty::Tone::Muted,
        ),
        (None, Some(reason)) => (format!("{name} missing: {reason}"), crate::tty::Tone::Warn),
        (None, None) => (format!("{name} not decided"), crate::tty::Tone::Warn),
    }
}

fn lillux_resident_quote() -> Option<u64> {
    ryeos_node::capability_report::resident_region_bytes().ok()
}

fn capability_section(
    report: Option<&ryeos_node::capability_report::SignedNodeCapabilityReport>,
    check: Option<&ryeos_core_tools::actions::doctor::CheckResult>,
) -> crate::tty::Section {
    let mut section = crate::tty::Section::named("capabilities");
    let Some(signed) = report else {
        let note = check
            .map(|check| check.detail.to_string())
            .unwrap_or_else(|| "not inspected".to_owned());
        section.rows.push(
            crate::tty::Row::text(format!("no verified capability report: {note}"))
                .with_tone(crate::tty::Tone::Warn),
        );
        return section;
    };
    let report = &signed.report;
    let composition = &report.composition;
    section.rows.push(crate::tty::Row::key_value(
        "profile",
        composition.profile.as_deref().unwrap_or("unrecorded"),
    ));
    section.rows.push(crate::tty::Row::key_value(
        "host class",
        &composition.host_class,
    ));
    section.rows.push(crate::tty::Row::key_value(
        "bundles",
        composition.bundles.join(", "),
    ));
    section.rows.push(crate::tty::Row::key_value(
        "compiled features",
        &if composition.compiled_features.is_empty() {
            "none".to_owned()
        } else {
            composition.compiled_features.join(", ")
        },
    ));
    section.rows.push(crate::tty::Row::key_value(
        "daemon binary",
        &report.daemon_digest,
    ));
    let (storage, storage_tone) = app_root_storage_line(report);
    section
        .rows
        .push(crate::tty::Row::key_value("app root storage", &storage).with_tone(storage_tone));
    for (name, root) in &report.in_place_roots {
        let (text, tone) = in_place_root_line(root);
        section.rows.push(
            crate::tty::Row::key_value(format!("in-place root {name}"), &text).with_tone(tone),
        );
    }
    for (key, name) in [
        (
            "durable state",
            lillux::process_control::PERSISTENCE_DURABLE_STATE,
        ),
        (
            "credential home",
            ryeos_node::capability_report::CREDENTIAL_PRIVATE_HOME,
        ),
    ] {
        let (text, tone) = decision_line(report, name);
        section
            .rows
            .push(crate::tty::Row::key_value(key, &text).with_tone(tone));
    }
    let exposure = &report.exposure;
    section.rows.push(crate::tty::Row::key_value(
        "listeners",
        &if exposure.listeners.is_empty() {
            "none".to_owned()
        } else {
            exposure.listeners.join(", ")
        },
    ));
    let ingress = match (&exposure.ingress, &exposure.ingress_unattested) {
        (Some(evidence), _) => format!("{}: {}", evidence.source.as_str(), evidence.basis),
        (None, reason) => format!(
            "unattested: {}",
            reason.as_deref().unwrap_or("no reason recorded")
        ),
    };
    section
        .rows
        .push(crate::tty::Row::key_value("ingress", &ingress));
    let generation = match check.map(|check| &check.detail["current"]) {
        Some(serde_json::Value::Bool(true)) => "current".to_owned(),
        Some(serde_json::Value::Object(detail)) => match (detail.get("stale"), detail.get("error"))
        {
            (Some(reason), _) => format!(
                "stale: {}; start the node to refresh it",
                reason.as_str().unwrap_or("unknown")
            ),
            (None, Some(error)) => format!("unknown: {}", error.as_str().unwrap_or("unknown")),
            (None, None) => "unknown".to_owned(),
        },
        _ => "unknown".to_owned(),
    };
    section.rows.push(crate::tty::Row::key_value(
        "report",
        format!("{} ({generation})", report.generated_at),
    ));
    let basis_name = |proof: &lillux::process_control::ResidencyProof| {
        proof.capability_name().unwrap_or("an unknown basis")
    };
    // The signed report records the basis as of the daemon's start; whether
    // it still holds is checked again now.
    let residency = match (&report.established_residency, &report.host.residency) {
        (Some(proof), _) => {
            format!(
                "{} (established, as of startup): {}",
                basis_name(proof),
                proof.basis()
            )
        }
        (None, Some(proof)) => {
            format!(
                "{} (planned before reservation, as of startup): {}",
                basis_name(proof),
                proof.basis()
            )
        }
        (None, None) => report
            .host
            .residency_refusal
            .clone()
            .unwrap_or_else(|| "not proven".to_owned()),
    };
    section
        .rows
        .push(crate::tty::Row::key_value("residency", &residency));
    if let Some(proof) = report
        .established_residency
        .as_ref()
        .or(report.host.residency.as_ref())
    {
        let (now, tone) = match proof.confirm_swap_unreachable() {
            Ok(()) => (
                format!("{} still holds", basis_name(proof)),
                crate::tty::Tone::Muted,
            ),
            Err(reason) => (
                format!("{} no longer holds: {reason}", basis_name(proof)),
                crate::tty::Tone::Warn,
            ),
        };
        section.rows.push(
            crate::tty::Row::key_value("residency now", format!("{now} (checked from this shell)"))
                .with_tone(tone),
        );
    }
    let host = &report.host;
    let enclosure_exit = match (&host.enclosure_exit, &host.enclosure_exit_refusal) {
        (Some(evidence), _) => format!("{}: {}", evidence.source.as_str(), evidence.basis),
        (None, refusal) => format!(
            "not proven: {}",
            refusal.as_deref().unwrap_or("no reason recorded")
        ),
    };
    section.rows.push(crate::tty::Row::key_value(
        "enclosure exit",
        &enclosure_exit,
    ));
    // What a restart-generation witness recorded by this node can decide.
    let witness = match (report.generation.cgroup_enclosure, &host.enclosure_exit) {
        (Some(inode), Some(evidence)) => format!(
            "boot and container enclosure inode {inode} ({})",
            evidence.source.as_str()
        ),
        (Some(_), None) => "boot only; an enclosure change on the same boot is undecided because \
                            the node's exit is not proven to end its enclosure"
            .to_owned(),
        (None, _) => "boot only; the node is not the whole of a container enclosure".to_owned(),
    };
    section
        .rows
        .push(crate::tty::Row::key_value("generation witness", &witness));
    let floor = &report.floor;
    let floor_tone = if floor.admitted {
        crate::tty::Tone::Good
    } else {
        crate::tty::Tone::Danger
    };
    section.rows.push(
        crate::tty::Row::key_value(
            "requires",
            format!(
                "{} — {}",
                floor
                    .requires
                    .iter()
                    .map(floor_entry_text)
                    .collect::<Vec<_>>()
                    .join(", "),
                if floor.admitted { "met" } else { "NOT met" }
            ),
        )
        .with_tone(floor_tone),
    );
    for (label, met) in &floor.met_by {
        // Only an admission on a weaker grade than the entry's strongest
        // name is worth a warning.
        let strongest = floor
            .requires
            .iter()
            .find(|entry| entry.label() == *label)
            .is_some_and(|entry| lillux::process_control::met_by_strongest(entry, &met.name));
        let proof = format!("from {} ({})", met.provider, met.source.as_str());
        let (text, tone) = if strongest {
            (
                format!("  met {label} by {} {proof}", met.name),
                crate::tty::Tone::Muted,
            )
        } else {
            (
                format!(
                    "  met {label} by {} {proof}, a weaker grade it names",
                    met.name
                ),
                crate::tty::Tone::Warn,
            )
        };
        section
            .rows
            .push(crate::tty::Row::text(text).with_tone(tone));
    }
    for (name, reason) in &floor.unmet {
        section.rows.push(
            crate::tty::Row::text(format!("  unmet {name}: {reason}"))
                .with_tone(crate::tty::Tone::Danger),
        );
    }
    for (name, evidence) in &report.provided {
        let source = evidence.source.as_str();
        section.rows.push(
            crate::tty::Row::text(format!(
                "  proves {name} ({source} by {}): {}",
                evidence.provider, evidence.basis
            ))
            .with_tone(crate::tty::Tone::Muted),
        );
    }
    for (name, reason) in &report.missing {
        section.rows.push(
            crate::tty::Row::text(format!("  cannot prove {name}: {reason}"))
                .with_tone(crate::tty::Tone::Muted),
        );
    }
    section
}

/// One floor entry as the doctor shows it: its label, then the grades and
/// providers it accepts when it names any.
fn floor_entry_text(entry: &lillux::process_control::CapabilityRequirement) -> String {
    let mut text = entry.label();
    let mut constraints = Vec::new();
    if !entry.accepted_grades().is_empty() {
        constraints.push(format!("accept {}", entry.accepted_grades().join("|")));
    }
    if !entry.providers().is_empty() {
        constraints.push(format!("providers {}", entry.providers().join("|")));
    }
    if !constraints.is_empty() {
        text.push_str(&format!(" [{}]", constraints.join("; ")));
    }
    text
}

/// Doctor row for the browser-session policy: present, signed, valid. The
/// live session count needs the running node and is reported as not
/// available offline.
fn ui_browser_sessions_check(
    app_root: &std::path::Path,
    initialized: bool,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, NA, OK};
    use ryeos_node_runtime::node_policy::sections::ui_browser_sessions::UiBrowserSessionPolicy;
    if !initialized {
        return check(
            "ui_browser_sessions",
            NA,
            serde_json::json!({ "note": "not initialized" }),
        );
    }
    let loaded = (|| -> Result<UiBrowserSessionPolicy> {
        let isolation =
            ryeos_node_runtime::engine_init::load_locked_registered_definition_isolation(app_root)?;
        let node_trust = isolation
            .registered_generation_node_trust()
            .context("retained isolation generation omitted node trust")?;
        let policy = crate::node_descriptors::load_verified_policy_snapshot_with_trust(
            app_root, node_trust,
        )?;
        Ok(policy.require::<UiBrowserSessionPolicy>()?.clone())
    })();
    match loaded {
        Ok(policy) => check(
            "ui_browser_sessions",
            OK,
            serde_json::json!({
                "session_ttl_secs": policy.session_ttl_secs,
                "session_idle_secs": policy.session_idle_secs,
                "launch_token_ttl_secs": policy.launch_token_ttl_secs,
                "session_scopes": policy.session_scopes,
                "live_sessions": "n/a offline: needs the running node",
            }),
        ),
        Err(error) => {
            let error = ryeos_node::name_policy_generation_cure(app_root, error);
            if let Some(detail) = stale_section_schema_detail(&error) {
                return check("ui_browser_sessions", FAIL, detail);
            }
            check(
                "ui_browser_sessions",
                FAIL,
                serde_json::json!({
                    "error": format!("{error:#}"),
                    "fix": "publish a complete valid `.ryeos/node/policies/` generation whose ui_browser_sessions section is schema 7 (session_ttl_secs, session_idle_secs, launch_token_ttl_secs, session_scopes, max_art_grants, frame_ancestors); then run `ryeos node doctor` again",
                }),
            )
        }
    }
}

/// Doctor row `vault_names_without_ceiling`: the sealed vault names that the
/// node's signed `sealed_vault_names` policy does not list. Such a name is
/// operator-only, so a principal that received it before the ceilings existed
/// no longer does until the operator lists it. Reads names only, through the
/// read-only vault open; no value leaves the store.
fn vault_names_without_ceiling_check(
    app_root: &std::path::Path,
    initialized: bool,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, NA};
    use ryeos_node_runtime::node_policy::sections::sealed_vault_names::SealedVaultNamesPolicy;
    const NAME: &str = "vault_names_without_ceiling";
    if !initialized {
        return check(NAME, NA, serde_json::json!({ "note": "not initialized" }));
    }
    let policy = (|| -> Result<SealedVaultNamesPolicy> {
        let isolation =
            ryeos_node_runtime::engine_init::load_locked_registered_definition_isolation(app_root)?;
        let node_trust = isolation
            .registered_generation_node_trust()
            .context("retained isolation generation omitted node trust")?;
        let policy = crate::node_descriptors::load_verified_policy_snapshot_with_trust(
            app_root, node_trust,
        )?;
        Ok(policy.require::<SealedVaultNamesPolicy>()?.clone())
    })();
    let policy = match policy {
        Ok(policy) => policy,
        Err(error) => {
            return check(
                NAME,
                FAIL,
                serde_json::json!({
                    "error": format!("{error:#}"),
                    "fix": "the node policy generation has no valid `sealed_vault_names` section; with the node stopped, run `ryeos node reset policy-generation` from a profile that carries it, then run `ryeos node doctor` again",
                }),
            );
        }
    };
    let stored =
        ryeos_app::vault::SealedEnvelopeVault::open_read_only(app_root).operator_secret_names();
    vault_ceiling_row(stored, &policy)
}

/// The row for a read of the stored names against the node's policy. A store
/// that cannot be read is a warning, not a verdict on the names.
fn vault_ceiling_row(
    stored: Result<Vec<String>>,
    policy: &ryeos_node_runtime::node_policy::sections::sealed_vault_names::SealedVaultNamesPolicy,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{OK, WARN};
    const NAME: &str = "vault_names_without_ceiling";
    let stored = match stored {
        Ok(stored) => stored,
        Err(error) => {
            return check(
                NAME,
                WARN,
                serde_json::json!({
                    "error": format!("{error:#}"),
                    "note": "the vault names could not be read, so ceilings were not compared",
                }),
            );
        }
    };
    let without: Vec<&String> = stored
        .iter()
        .filter(|name| policy.entry(name).is_none())
        .collect();
    if without.is_empty() {
        return check(
            NAME,
            OK,
            serde_json::json!({
                "vault_names": stored.len(),
                "ceilinged_names": policy.names.len(),
            }),
        );
    }
    check(
        NAME,
        WARN,
        serde_json::json!({
            "names": without,
            "note": "these vault names have no recipient or writer ceiling, so only the configured local operator may receive or write them",
            "fix": "to let another principal receive or write a name, add an entry for it to a sealed_vault_names source (name, recipients, writers) and apply it with the node stopped: `ryeos node policy-apply sealed_vault_names <source.yaml>`; names that only the operator uses need no entry",
        }),
    )
}

/// The `host_service_manager` row: the native service manager host setup
/// would use on this host, found by probing, or why there is none.
fn host_service_manager_check(
    probed: std::result::Result<lillux::HostServiceProbe, lillux::HostServiceManagerRefusal>,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{OK, WARN};
    match probed {
        Ok(probe) => check(
            "host_service_manager",
            OK,
            serde_json::json!({ "manager": probe.manager.as_str(), "reason": probe.reason }),
        ),
        Err(refusal) => check(
            "host_service_manager",
            WARN,
            serde_json::json!({
                "error": refusal.to_string(),
                "note": "host setup cannot place a native host service on this host",
            }),
        ),
    }
}

/// Build a check row in core-tools doctor vocabulary (its constructor is
/// module-private; the fields are the contract).
/// The `host_services` row: WARN when a ryeos node service records an app
/// root that no longer exists; NA when this host has no native service
/// directory readable without root.
fn host_services_check(
    listing: Result<Option<Vec<ryeos_node::supervision::NodeHostService>>>,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{NA, OK, WARN};
    let services = match listing {
        Ok(Some(services)) => services,
        Ok(None) => {
            return check(
                "host_services",
                NA,
                serde_json::json!({
                    "note": "no native service directory is readable without root here; orphaned host services cannot be listed",
                }),
            );
        }
        Err(error) => {
            return check(
                "host_services",
                WARN,
                serde_json::json!({
                    "error": format!("{error:#}"),
                    "note": "native host services could not be enumerated",
                }),
            );
        }
    };
    let orphaned: Vec<_> = services
        .iter()
        .filter(|service| service.orphaned())
        .map(|service| serde_json::json!({ "name": service.name, "app_root": service.app_root }))
        .collect();
    let unrecognized: Vec<_> = services
        .iter()
        .filter_map(|service| {
            service
                .problem
                .as_ref()
                .map(|problem| serde_json::json!({ "name": service.name, "problem": problem }))
        })
        .collect();
    let log_problems: Vec<_> = services
        .iter()
        .filter(|service| service.app_root.is_some())
        .filter_map(|service| {
            service.log_problem.as_ref().map(
                |problem| serde_json::json!({ "name": service.name, "log_directory": problem }),
            )
        })
        .collect();
    if orphaned.is_empty() && !log_problems.is_empty() {
        return check(
            "host_services",
            WARN,
            serde_json::json!({
                "services": services.len(),
                "log_directories": log_problems,
                "unrecognized": unrecognized,
                "note": "a host service's log directory is absent or not exactly as host setup creates it, so its logger cannot start",
                "fix": "with the node stopped, follow each problem's remedy, then run: ryeos node host setup --confirm",
            }),
        );
    }
    if orphaned.is_empty() {
        let mut detail = serde_json::json!({
            "services": services.len(),
            "unrecognized": unrecognized,
        });
        // Informational only: setup's receipt stated this once.
        if let Ok(Some(lillux::LogRootAdmission::Found)) = lillux::host_log_root_admission() {
            detail["log_root"] = "admitted as found at setup (not created by Lillux)".into();
        }
        return check("host_services", OK, detail);
    }
    check(
        "host_services",
        WARN,
        serde_json::json!({
            "services": services.len(),
            "orphaned": orphaned,
            "log_directories": log_problems,
            "unrecognized": unrecognized,
            "note": "these host services belong to nodes whose app root no longer exists",
            "fix": "run: ryeos node host retire --orphaned --confirm",
        }),
    )
}

/// The `bundle_publisher_service` row, present only when the node's host
/// association declares a publisher: whether its supervisor answers, the
/// desired state it follows (the node's), and its last recorded pre-exec
/// launch failure.
fn bundle_publisher_service_check(
    app_root: &Path,
) -> Option<ryeos_core_tools::actions::doctor::CheckResult> {
    use ryeos_core_tools::actions::doctor::{FAIL, OK, WARN};
    let service = match ryeos_node::supervision::InstalledService::discover_app_root(app_root) {
        Ok(Some(service)) if service.binding.bundle_publisher.is_some() => service,
        Ok(_) => return None,
        Err(error) => {
            return Some(check(
                "bundle_publisher_service",
                WARN,
                serde_json::json!({
                    "error": format!("{error:#}"),
                    "note": "the host association could not be read, so its publisher service cannot be checked",
                }),
            ));
        }
    };
    let declaration = service.binding.bundle_publisher.as_ref()?;
    let desired = service.desired_state().map(|state| match state {
        ryeos_node::supervision::DesiredState::Up => "up",
        ryeos_node::supervision::DesiredState::Down => "down",
    });
    let detail = |extra: serde_json::Value| {
        let mut detail = serde_json::json!({
            "bind": declaration.bind.to_string(),
            "desired": desired.as_ref().ok(),
        });
        if let (Some(detail), Some(extra)) = (detail.as_object_mut(), extra.as_object()) {
            detail.extend(extra.clone());
        }
        detail
    };
    if let Err(error) = service.check_publisher_supervisor() {
        return Some(check(
            "bundle_publisher_service",
            FAIL,
            detail(serde_json::json!({
                "error": format!("{error:#}"),
                "note": "the publisher's supervisor does not answer",
            })),
        ));
    }
    match service.publisher_launch_failure() {
        Ok(None) => Some(check(
            "bundle_publisher_service",
            OK,
            detail(serde_json::json!({})),
        )),
        Ok(Some(failure)) => Some(check(
            "bundle_publisher_service",
            WARN,
            detail(serde_json::json!({
                "launch_failure": {
                    "failed_at": failure.failed_at,
                    "error": failure.error,
                },
                "note": "the publisher's last launch failed before it ran",
            })),
        )),
        Err(error) => Some(check(
            "bundle_publisher_service",
            WARN,
            detail(serde_json::json!({ "error": format!("{error:#}") })),
        )),
    }
}

/// Every `Operator`-role signer this node holds as active. Such a signer is
/// the node's operator wherever the node asks, exactly as the configured
/// operator key is; another key of the operator's principal is not, and acts
/// only on its own grant. The row names each active signer so the operator sees who
/// holds that standing, and the cure for a key that should have it.
fn operator_signers_check(
    records: &[ryeos_engine::trust::SignerRecord],
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{OK, WARN};
    let active: Vec<serde_json::Value> = records
        .iter()
        .filter(|record| {
            record.role == ryeos_engine::trust::SignerRole::Operator
                && record.status == ryeos_engine::trust::SignerStatus::Active
        })
        .map(|record| {
            serde_json::json!({
                "fingerprint": record.fingerprint,
                "label": record.label,
            })
        })
        .collect();
    if active.is_empty() {
        return check(
            "operator_signers",
            WARN,
            serde_json::json!({
                "signers": active,
                "note": "no active Operator-role signer: only the configured operator key is the operator here",
                "fix": "give a key operator standing on this node with `ryeos trust pin --role operator <key>`",
            }),
        );
    }
    check(
        "operator_signers",
        OK,
        serde_json::json!({
            "signers": active,
            "note": "each active Operator-role signer is the operator on this node; another key of the operator's principal is not, and acts only on its own grant",
            "fix": "to give another key operator standing, run `ryeos trust pin --role operator <key>`",
        }),
    )
}

/// The `remote_pins` doctor row.
/// The two project registration rows. `project_registrations` verifies every
/// record under the node key and warns when one name lists more than one
/// checkout: names are free text, so two unrelated checkouts registered under
/// one name would share its trust at the cut. `project_registration_declarations`
/// warns for each registered checkout that is gone or no longer declares the
/// registered name.
/// Owner+name trust rows: signer records this node refuses (path project
/// entries from before the cut), unscoped project-space signers other than the
/// operator and the authoring key, and endorsements whose project this node
/// neither has a registration for nor holds a head of.
/// The `known_public_trust` row: a known-public key (the development
/// publisher key) trusted beside a profile or bundle signed by an official
/// publisher key is a mixed node and fails, with the same code start and
/// trust-add refuse with. A development node whose other bundles are signed by
/// third-party keys is a warning: anything signed with the public key loads
/// beside them. A retired known-public key a build admits is a warning until it
/// is revoked.
fn known_public_trust_check(
    app_root: &Path,
    records: &[ryeos_engine::trust::SignerRecord],
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, OK, WARN};
    let store = match ryeos_engine::trust::TrustStore::load_node_registry(app_root) {
        Ok(store) => store,
        Err(error) => {
            return check(
                "known_public_trust",
                FAIL,
                serde_json::json!({ "error": error.to_string() }),
            );
        }
    };
    if let Err(error) =
        ryeos_node_runtime::bundle_bootstrap::judge_installed_node(app_root, &store, None)
    {
        if let Some(refused) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<ryeos_engine::trust::KnownPublicTrustRefused>())
        {
            return check(
                "known_public_trust",
                FAIL,
                serde_json::json!({
                    "code": refused.code(),
                    "fingerprint": refused.fingerprint,
                    "status": refused.status.as_str(),
                    "official_signer": refused.official_signer,
                    "fix": "this node trusts a key whose private half is public beside bundles signed by the official publisher key. Reinstall from an official-signed set without the development trust file; on a node that keeps state, replace its dev-signed bundles with official-signed ones, then retire and revoke the development key",
                }),
            );
        }
        let code = error
            .chain()
            .find_map(|cause| {
                cause.downcast_ref::<ryeos_engine::trust::KnownPublicTrustUnjudgeable>()
            })
            .map(|refused| refused.code())
            .unwrap_or(ryeos_engine::trust::KNOWN_PUBLIC_TRUST_UNJUDGEABLE_CODE);
        return check(
            "known_public_trust",
            FAIL,
            serde_json::json!({
                "code": code,
                "error": format!("{error:#}"),
                "fix": "this node trusts a known-public key and a bundle's signer cannot be read; repair or remove that bundle, or reinstall without the development trust file",
            }),
        );
    }
    // The judgment above has read every signer whenever a known-public key is
    // held; without one there is nothing to warn about.
    let verifying = ryeos_node_runtime::bundle_bootstrap::installed_bundle_signer_fingerprints(
        app_root, &store,
    )
    .unwrap_or_default();
    if let Some((known_public, third_party)) = ryeos_engine::trust::known_public_beside_third_party(
        records
            .iter()
            .map(|record| (record.fingerprint.as_str(), record.status)),
        verifying.iter().map(String::as_str),
    ) {
        let label = records
            .iter()
            .find(|record| record.fingerprint == known_public)
            .map(|record| record.label.as_str())
            .unwrap_or("");
        return check(
            "known_public_trust",
            WARN,
            serde_json::json!({
                "known_public": known_public,
                "label": label,
                "third_party_signer": third_party,
                "note": format!("this node trusts the known-public key {known_public} ({label}): anything signed with it loads beside the bundles signed by {third_party}. That is fine for development; a node that serves anyone is initialised without the development trust file"),
            }),
        );
    }
    let retired = ryeos_engine::trust::retired_known_public(
        records
            .iter()
            .map(|record| (record.fingerprint.as_str(), record.status)),
    );
    if retired.is_empty() {
        check(
            "known_public_trust",
            OK,
            serde_json::json!({ "mixed": false }),
        )
    } else {
        check(
            "known_public_trust",
            WARN,
            serde_json::json!({
                "retired_known_public": retired,
                "fix": "the development key is retired but still on the registry: finish the move by revoking it once only official-signed bundles remain",
            }),
        )
    }
}

fn trust_identity_checks(app_root: &Path) -> Vec<ryeos_core_tools::actions::doctor::CheckResult> {
    use ryeos_core_tools::actions::doctor::{FAIL, OK, WARN};
    let node_key = match ryeos_engine::trust::load_node_verifying_key(app_root) {
        Ok(key) => key,
        Err(error) => {
            return vec![check(
                "signer_records_refused",
                FAIL,
                serde_json::json!({ "error": error.to_string() }),
            )];
        }
    };
    let mut rows = Vec::new();
    let loaded = ryeos_engine::trust::load_signer_records_reporting(
        &ryeos_engine::trust::signers_dir(app_root),
        &node_key,
    );
    let records = match loaded {
        Ok((records, refused)) => {
            rows.push(if refused.is_empty() {
                check("signer_records_refused", OK, serde_json::json!({ "refused": 0 }))
            } else {
                check(
                    "signer_records_refused",
                    WARN,
                    serde_json::json!({
                        "refused": refused.iter().map(ToString::to_string).collect::<Vec<_>>(),
                        "fix": "these signers are unusable: their records name project paths. Re-scope each with `ryeos trust scope <fingerprint> --project pid:v1:<owner>/<name>` (or --any-project, or leave project space) on a build from before the owner+name cut, or re-pin it",
                    }),
                )
            });
            records
        }
        Err(error) => {
            rows.push(check(
                "signer_records_refused",
                FAIL,
                serde_json::json!({ "error": error.to_string() }),
            ));
            return rows;
        }
    };
    rows.push(known_public_trust_check(app_root, &records));
    rows.push(operator_signers_check(&records));
    let unscoped: Vec<serde_json::Value> = records
        .iter()
        .filter(|record| {
            record.status != ryeos_engine::trust::SignerStatus::Revoked
                && !matches!(
                    record.role,
                    ryeos_engine::trust::SignerRole::Operator
                        | ryeos_engine::trust::SignerRole::Authoring
                )
                && record
                    .scope
                    .spaces
                    .contains(&ryeos_engine::trust::SignerSpace::Project)
                && record.scope.projects.is_empty()
        })
        .map(|record| {
            serde_json::json!({
                "fingerprint": record.fingerprint,
                "label": record.label,
                "role": record.role.as_str(),
            })
        })
        .collect();
    rows.push(if unscoped.is_empty() {
        check("unscoped_project_signers", OK, serde_json::json!({ "signers": 0 }))
    } else {
        check(
            "unscoped_project_signers",
            WARN,
            serde_json::json!({
                "signers": unscoped,
                "note": "trusted in every checkout, registered or not",
                "fix": "narrow with `ryeos trust scope <fingerprint> --project pid:v1:<owner>/<name>` unless every project should trust it",
            }),
        )
    });
    let chain = match ryeos_engine::trust::load_event_chain(
        &ryeos_engine::trust::events_dir(app_root),
        &node_key,
    ) {
        Ok(chain) => chain,
        Err(error) => {
            rows.push(check(
                "project_owners",
                FAIL,
                serde_json::json!({ "error": error.to_string() }),
            ));
            return rows;
        }
    };
    let graph = ryeos_engine::trust::SuccessionGraph::build(&records, &chain);
    rows.push(check(
        "project_owners",
        OK,
        serde_json::json!({
            "owners": graph.principals().iter().map(|summary| serde_json::json!({
                "owner": summary.principal,
                "root_key": summary.root_key,
                "current_keys": summary.current_keys,
                "revoked_keys": summary.revoked_keys,
            })).collect::<Vec<_>>(),
            "note": "each project owner (pid:v1:) with the key its principal is named after and the active keys that act for it",
        }),
    ));
    let corrupt: Vec<String> = graph
        .corrupt_chains()
        .iter()
        .map(ToString::to_string)
        .collect();
    rows.push(if corrupt.is_empty() {
        check("owner_chains_corrupt", OK, serde_json::json!({ "corrupt": 0 }))
    } else {
        check(
            "owner_chains_corrupt",
            FAIL,
            serde_json::json!({
                "corrupt": corrupt,
                "fix": "the signer registry's succession events loop; restore .ryeos/node/trust from a backup of the node state",
            }),
        )
    });
    rows.push(crate::doctor_record_keys::key_links_retired(app_root));
    rows.push(crate::doctor_hook_layer::hook_layer_renamed(app_root));
    rows.push(crate::doctor_record_keys::principal_keys_without_grant(
        app_root,
    ));
    rows.push(principals_row(app_root, &node_key));
    let public_successions: Vec<serde_json::Value> = chain
        .iter()
        .filter(|event| {
            event.kind == ryeos_engine::trust::TrustEventKind::Succeeded
                && event
                    .predecessor
                    .as_deref()
                    .is_some_and(ryeos_engine::trust::is_known_public)
        })
        .map(|event| {
            serde_json::json!({
                "successor": event.signer,
                "predecessor": event.predecessor,
                "seq": event.seq,
            })
        })
        .collect();
    rows.push(if public_successions.is_empty() {
        check("succession_from_public_key", OK, serde_json::json!({ "successions": 0 }))
    } else {
        check(
            "succession_from_public_key",
            FAIL,
            serde_json::json!({
                "successions": public_successions,
                "note": "the predecessor's private key is public, so anyone could have signed this succession statement; the successor inherits that key's principal",
                "fix": "revoke the successor with `ryeos trust revoke <fingerprint>` and pin the intended key directly",
            }),
        )
    });
    let v1_records: Vec<&str> = records
        .iter()
        .filter(|record| record.schema == ryeos_engine::trust::SIGNER_RECORD_SCHEMA_V1)
        .map(|record| record.fingerprint.as_str())
        .collect();
    rows.push(check(
        "signer_records_v1",
        if v1_records.is_empty() { OK } else { WARN },
        serde_json::json!({
            "records": v1_records,
            "note": "pre-cut records with no project entries read unchanged; each is rewritten as v2 the next time it changes, and the v1 reader goes at the next signer-record schema change",
        }),
    ));
    let registrations =
        ryeos_node::project_registry::load_registrations(app_root, &node_key).unwrap_or_default();
    let refs_root = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf())
        .state()
        .join("refs");
    let endorsed = ryeos_engine::trust::EndorsementLedger::load(app_root, &node_key)
        .ok()
        .and_then(|ledger| {
            let store = ryeos_engine::trust::TrustStore::from_registry(node_key, records)
                .ok()?
                .with_succession_chain(&chain);
            ryeos_engine::trust::EndorsementIndex::build(&ledger, &store).ok()
        })
        .map(|index| index.projects())
        .unwrap_or_default();
    let idle: Vec<String> = endorsed
        .into_iter()
        .filter(|identity| {
            let registered = registrations
                .iter()
                .any(|loaded| &loaded.registration.identity == identity);
            let head = refs_root
                .join(
                    ryeos_state::project_identity::ProjectHeadKey::for_project(identity).ref_path(),
                )
                .is_file();
            !registered && !head
        })
        .map(|identity| identity.to_string())
        .collect();
    rows.push(if idle.is_empty() {
        check("endorsements_covering_nothing", OK, serde_json::json!({ "projects": 0 }))
    } else {
        check(
            "endorsements_covering_nothing",
            WARN,
            serde_json::json!({
                "projects": idle,
                "note": "covers nothing here: no registration and no head of these projects on this node",
            }),
        )
    });
    rows
}

fn project_registration_checks(
    app_root: &Path,
) -> Vec<ryeos_core_tools::actions::doctor::CheckResult> {
    use ryeos_core_tools::actions::doctor::{FAIL, NA, OK, WARN};
    let loaded = ryeos_engine::trust::load_node_verifying_key(app_root)
        .map_err(anyhow::Error::new)
        .and_then(|key| ryeos_node::project_registry::load_registrations_reporting(app_root, &key));
    let (registrations, pre_cut) = match loaded {
        Ok(loaded) => loaded,
        Err(error) => {
            return vec![
                check(
                    "project_registrations",
                    FAIL,
                    serde_json::json!({
                        "error": format!("{error:#}"),
                        "fix": "remove the unsigned, edited or stray entry under .ryeos/node/projects, then register the checkout again with `ryeos project register`",
                    }),
                ),
                check(
                    "project_registration_declarations",
                    NA,
                    serde_json::json!({ "note": "registrations did not verify" }),
                ),
            ];
        }
    };
    let shared: Vec<serde_json::Value> = registrations
        .iter()
        .filter(|loaded| loaded.registration.paths.len() > 1)
        .map(|loaded| {
            serde_json::json!({
                "identity": loaded.registration.identity,
                "paths": loaded.registration.paths,
                "fix": "unregister every checkout that is not this project with `ryeos project unregister <path>`",
            })
        })
        .collect();
    let registered = registrations.len();
    let registrations_row = if shared.is_empty() {
        check(
            "project_registrations",
            OK,
            serde_json::json!({ "registrations": registered, "signature": "verified" }),
        )
    } else {
        check(
            "project_registrations",
            WARN,
            serde_json::json!({ "registrations": registered, "names_with_several_checkouts": shared }),
        )
    };
    let mut stale = Vec::new();
    let mut drifted = Vec::new();
    for loaded in &registrations {
        let identity = &loaded.registration.identity;
        for path in &loaded.registration.paths {
            // The source manifest is read only to compare its name with the
            // manifest's; it never decides identity.
            let source = std::fs::read(path.join(".ryeos/manifest.source.yaml"))
                .ok()
                .and_then(|bytes| {
                    ryeos_state::project_identity::ProjectDeclaration::parse(&bytes).ok()
                });
            let manifest =
                std::fs::read(path.join(ryeos_state::project_identity::PROJECT_DECLARATION_PATH))
                    .ok()
                    .and_then(|bytes| {
                        ryeos_state::project_identity::ProjectDeclaration::parse(&bytes).ok()
                    });
            if let (Some(source), Some(manifest)) = (source, manifest)
                && source.name != manifest.name
            {
                drifted.push(serde_json::json!({
                    "checkout": path,
                    "manifest_source_name": source.name.as_str(),
                    "manifest_name": manifest.name.as_str(),
                    "fix": "regenerate .ryeos/manifest.yaml from .ryeos/manifest.source.yaml with `ryeos bundle manifest-sign <checkout>` before registering",
                }));
            }
            let declared = ryeos_node::project_registry::inspect_checkout(app_root, path);
            let problem = match declared {
                Ok((_, Some(name))) if &name == identity.name() => None,
                Ok((_, Some(name))) => Some(format!("declares `{name}`")),
                Ok((_, None)) => Some("has no manifest name".to_owned()),
                Err(error) => Some(format!("{error:#}")),
            };
            if let Some(problem) = problem {
                stale.push(serde_json::json!({
                    "identity": identity,
                    "path": path,
                    "problem": problem,
                    "fix": format!("restore the checkout's .ryeos/manifest.yaml (name: {}) or `ryeos project unregister {} --name {}`", identity.name(), path.display(), identity.name()),
                }));
            }
        }
    }
    let declarations_row = if stale.is_empty() {
        check(
            "project_registration_declarations",
            OK,
            serde_json::json!({ "registrations": registered }),
        )
    } else {
        check(
            "project_registration_declarations",
            WARN,
            serde_json::json!({ "stale_checkouts": stale }),
        )
    };
    let pre_cut_row = check(
        "project_registrations_pre_cut",
        if pre_cut.is_empty() { OK } else { WARN },
        serde_json::json!({
            "owner_directories": pre_cut,
            "note": "registrations written before the owner+name cut name the owner by key fingerprint and are never read as trust",
            "fix": "register each checkout again with `ryeos project register <checkout>`, then remove the old directory",
        }),
    );
    let mut rows = vec![registrations_row, declarations_row, pre_cut_row];
    if !drifted.is_empty() {
        rows.push(check(
            "project_manifest_name_drift",
            WARN,
            serde_json::json!({ "checkouts": drifted }),
        ));
    }
    rows
}

/// The bundle-release records row: how many records exist, how many hold
/// roots and how many CAS outputs they name. A record that cannot be read or
/// parsed fails the row with its path, why, and the abandon command, since GC
/// refuses to run while it is there.
fn release_records_check(app_root: &Path) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_app::bundle_publication::release_records::{
        ABANDON_RELEASE_RECORD_OPERATION, ReleaseRecordRoots, ReleaseRecordStore,
    };
    use ryeos_core_tools::actions::doctor::{FAIL, OK};
    let store = ReleaseRecordStore::for_app_root(app_root);
    let loaded = match store.load_each() {
        Ok(loaded) => loaded,
        Err(refusal) => {
            return check(
                "bundle_release_records",
                FAIL,
                serde_json::json!({
                    "path": refusal.path(),
                    "error": refusal.reason(),
                    "fix": "make the bundle-release operations directory readable by the node account",
                }),
            );
        }
    };
    let records = loaded.len();
    let mut readable = Vec::new();
    let mut unreadable = Vec::new();
    for entry in loaded {
        match entry {
            Ok(record) => readable.push(record),
            Err(refusal) => unreadable.push(serde_json::json!({
                "path": refusal.path(),
                "error": refusal.reason(),
                "fix": format!(
                    "ryeos node bundle-release abandon-record {} --reason \"<why>\" (the signed \
                     offline operation `{ABANDON_RELEASE_RECORD_OPERATION}`; the record is kept)",
                    refusal.path().display()
                ),
            })),
        }
    }
    let roots = ReleaseRecordRoots::of(&readable);
    // Bytes of the named outputs themselves; objects their closures reach
    // are not counted. An output absent from CAS is listed, since GC would
    // refuse its closure.
    let cas = lillux::CasStore::new(app_root.join(".ryeos/state/objects"));
    let mut held_bytes = 0u64;
    let mut absent_outputs = Vec::new();
    for (hash, found) in roots
        .object_hashes
        .iter()
        .map(|hash| (hash, cas.open_object(hash)))
        .chain(
            roots
                .blob_hashes
                .iter()
                .map(|hash| (hash, cas.open_blob(hash))),
        )
    {
        match found {
            Ok(Some((_, size))) => held_bytes += size,
            Ok(None) => absent_outputs.push(hash.clone()),
            Err(error) => unreadable.push(serde_json::json!({
                "output": hash,
                "error": format!("{error:#}"),
            })),
        }
    }
    let detail = serde_json::json!({
        "records": records,
        "rooted_records": roots.rooted_records.len(),
        "rooted_objects": roots.object_hashes.len(),
        "rooted_blobs": roots.blob_hashes.len(),
        "held_bytes": held_bytes,
        "absent_outputs": absent_outputs,
        "unreadable": unreadable,
    });
    if unreadable.is_empty() && absent_outputs.is_empty() {
        check("bundle_release_records", OK, detail)
    } else {
        check("bundle_release_records", FAIL, detail)
    }
}

fn remote_pins_check(app_root: &Path) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, OK};
    match ryeos_api::remote::config::load_remotes_report(app_root) {
        Ok(report) if report.invalid.is_empty() => {
            let mut remotes: Vec<serde_json::Value> = report
                .remotes
                .values()
                .map(|loaded| {
                    serde_json::json!({
                        "name": loaded.config.name,
                        "pin_source": loaded.pin_source.as_str(),
                        "signature": "verified",
                    })
                })
                .collect();
            remotes.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            check("remote_pins", OK, serde_json::json!({ "remotes": remotes }))
        }
        Ok(report) => {
            let mut invalid: Vec<serde_json::Value> = report
                .invalid
                .iter()
                .map(|entry| {
                    serde_json::json!({
                        "name": entry.name,
                        "code": entry.code,
                        "path": entry.config_path,
                        "error": entry.error,
                        "fix": entry.repair_hint,
                    })
                })
                .collect();
            invalid.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            check(
                "remote_pins",
                FAIL,
                serde_json::json!({ "invalid_remotes": invalid }),
            )
        }
        Err(error) => {
            let (code, fix) =
                match error.downcast_ref::<ryeos_api::remote::config::RemotePinError>() {
                    Some(typed) => (Some(typed.code()), typed.to_string()),
                    None => (None, format!("{error:#}")),
                };
            check(
                "remote_pins",
                FAIL,
                serde_json::json!({ "code": code, "error": format!("{error:#}"), "fix": fix }),
            )
        }
    }
}

/// The `registry_pins` doctor row: every registry pin record verified under
/// the node key. A record that does not verify, or a file in the directory
/// that is not a pin, fails the row naming the cure.
fn registry_pins_check(app_root: &Path) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::FAIL;
    match ryeos_api::registry_pin::list_registry_pins(app_root) {
        Ok(report) => registry_pins_row(&report),
        Err(error) => check(
            "registry_pins",
            FAIL,
            serde_json::json!({ "code": error.code(), "error": error.to_string() }),
        ),
    }
}

fn registry_pins_row(
    report: &ryeos_api::registry_pin::RegistryPinsReport,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, OK};
    let registries: Vec<serde_json::Value> = report
        .pins
        .iter()
        .map(|pin| {
            serde_json::json!({
                "name": pin.name,
                "url": pin.url,
                "node_fingerprint": pin.node_fingerprint,
                "signature": "verified",
            })
        })
        .collect();
    if report.invalid.is_empty() {
        return check(
            "registry_pins",
            OK,
            serde_json::json!({ "registries": registries }),
        );
    }
    let invalid: Vec<serde_json::Value> = report
        .invalid
        .iter()
        .map(|entry| {
            serde_json::json!({
                "name": entry.name,
                "code": entry.error.code(),
                "path": entry.path,
                "error": entry.error.to_string(),
                "fix": "remove the file, then pin the registry again with `ryeos registry add`",
            })
        })
        .collect();
    check(
        "registry_pins",
        FAIL,
        serde_json::json!({ "registries": registries, "invalid_registries": invalid }),
    )
}

/// The three bundle state rows: the inventory of node-owned homes and whether
/// each verifies, the homes kept after their bundle was removed, and whether
/// the node can enforce the mount that confines a home to its bundle.
fn bundle_state_checks(
    app_root: &std::path::Path,
    installed: &std::collections::BTreeSet<String>,
    isolation_enforced: Option<bool>,
) -> Vec<ryeos_core_tools::actions::doctor::CheckResult> {
    use ryeos_app::bundle_state_home::{RecordState, inventory, orphaned};
    use ryeos_core_tools::actions::doctor::{FAIL, OK, WARN};

    let key_path = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("identity")
        .join("private_key.pem");
    let homes = ryeos_node_runtime::identity::NodeIdentity::load(&key_path)
        .map_err(|error| format!("{error:#}"))
        .and_then(|identity| {
            inventory(app_root, identity.verifying_key()).map_err(|error| format!("{error:#}"))
        });
    let homes = match homes {
        Ok(homes) => homes,
        Err(error) => {
            return vec![check(
                "bundle_state_homes",
                FAIL,
                serde_json::json!({
                    "error": error,
                    "fix": "the node's bundle state directory could not be read; check its permissions",
                }),
            )];
        }
    };
    if homes.is_empty() {
        return vec![check(
            "bundle_state_homes",
            OK,
            serde_json::json!({ "homes": [], "note": "no bundle has opened a state home" }),
        )];
    }
    let describe = |home: &ryeos_app::bundle_state_home::HomeInventory| {
        serde_json::json!({
            "bundle": home.bundle_id,
            "record": match &home.record {
                RecordState::Verified => "verified".to_owned(),
                RecordState::Missing => "missing".to_owned(),
                RecordState::Invalid(reason) => format!("invalid: {reason}"),
            },
            "namespaces": home.namespaces.iter().map(|namespace| serde_json::json!({
                "name": namespace.name,
                "bytes": namespace.bytes,
                "problems": namespace.problems,
            })).collect::<Vec<_>>(),
            "bytes": home.total_bytes(),
            "problems": home.problems,
        })
    };
    let unsound: Vec<_> = homes.iter().filter(|home| !home.is_sound()).collect();
    let mut checks = vec![if unsound.is_empty() {
        check(
            "bundle_state_homes",
            OK,
            serde_json::json!({ "homes": homes.iter().map(describe).collect::<Vec<_>>() }),
        )
    } else {
        check(
            "bundle_state_homes",
            FAIL,
            serde_json::json!({
                "homes": homes.iter().map(describe).collect::<Vec<_>>(),
                "unsound": unsound.iter().map(|home| home.bundle_id.clone()).collect::<Vec<_>>(),
                "fix": "a home whose record is missing, foreign or tampered, whose namespace name is invalid, or whose directory is wider than 0700 was not made by this node or was changed; move it out of .ryeos/state/bundle-state, or restore it from a verified `ryeos node bundle-state export`",
            }),
        )
    }];
    let orphans = orphaned(&homes, installed);
    checks.push(if orphans.is_empty() {
        check("bundle_state_orphaned", OK, serde_json::json!({}))
    } else {
        check(
            "bundle_state_orphaned",
            WARN,
            serde_json::json!({
                "homes": orphans.iter().map(|home| serde_json::json!({
                    "bundle": home.bundle_id,
                    "bytes": home.total_bytes(),
                    "namespaces": home.namespaces.iter().map(|ns| ns.name.clone()).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
                "note": "removing a bundle keeps its state; these homes belong to bundles that are not installed",
                "fix": "reinstall the bundle to use the state again, or delete it with `ryeos node bundle-state remove --bundle <id> --confirm`",
            }),
        )
    });
    checks.push(match isolation_enforced {
        Some(true) => check("bundle_state_home_unenforced", OK, serde_json::json!({})),
        _ => check(
            "bundle_state_home_unenforced",
            WARN,
            serde_json::json!({
                "bundles": homes.iter().map(|home| home.bundle_id.clone()).collect::<Vec<_>>(),
                "note": "isolation is not enforced on this node, so a bundle's state home is a convention, not a boundary: a process running as the same user can read every bundle's state",
                "fix": "enforce isolation in the signed node policy (`.ryeos/node/policies/isolation.yaml`)",
            }),
        ),
    });
    checks
}

/// The detail of the `principals` row: each pinned principal with its head
/// and its keys grouped by state.
fn principals_detail(pins: &[ryeos_engine::trust::PrincipalPinEntry]) -> serde_json::Value {
    let principals: Vec<serde_json::Value> = pins
        .iter()
        .map(|entry| {
            let mut keys: std::collections::BTreeMap<&'static str, Vec<String>> =
                std::collections::BTreeMap::new();
            for (fp, state) in entry.record.keys() {
                keys.entry(
                    ryeos_node::offline_operation::handlers::principal_key_state_name(state),
                )
                .or_default()
                .push(fp.to_owned());
            }
            serde_json::json!({
                "principal": entry.principal.to_string(),
                "head_seq": entry.record.head_seq(),
                "head_digest": entry.record.head_digest(),
                "keys": keys,
            })
        })
        .collect();
    serde_json::json!({
        "principals": principals,
        "note": "a pinned record names the keys that act for a principal on this node; pin or extend one with `ryeos trust principal pin` and withdraw one with `ryeos trust principal unpin`",
    })
}

/// The `principals` doctor row: every pinned principal record, or the error
/// that keeps the pin store from loading.
fn principals_row(
    app_root: &Path,
    node_key: &lillux::crypto::PublicKey,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, OK};
    match ryeos_engine::trust::load_principal_pins(app_root, node_key) {
        Ok(pins) => check("principals", OK, principals_detail(&pins)),
        Err(error) => check(
            "principals",
            FAIL,
            serde_json::json!({ "error": error.to_string() }),
        ),
    }
}

/// The doctor row for a loaded bundle that was installed through a
/// publication: where its bytes came from, and that no release evidence chain
/// exists for it.
fn lane_marker_check(
    record: &ryeos_node_runtime::node_config_source::BundleRecord,
) -> Option<ryeos_core_tools::actions::doctor::CheckResult> {
    let lane = record.lane.as_ref()?;
    Some(check(
        &format!("bundle_lane:{}", record.name),
        ryeos_core_tools::actions::doctor::OK,
        serde_json::json!({
            "lane": lane.name,
            "publisher_fingerprint": lane.publisher_fingerprint,
            "node_fingerprint": lane.node_fingerprint,
            "record_hash": lane.record_hash,
            "note": "installed from a publication, not a release; no release evidence chain exists for this bundle",
        }),
    ))
}

/// The doctor row for a laned bundle the node did not load because it no
/// longer passes what the node admits: its stable code, the audit's message,
/// and the way out.
fn skipped_lane_check(
    bundle: &ryeos_node_runtime::bundle_bootstrap::SkippedLaneBundle,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    if bundle.code == ryeos_node_runtime::bundle_bootstrap::BUNDLE_SIGNER_REVOKED {
        let signer = bundle.signer.as_ref();
        return check(
            ryeos_node_runtime::bundle_bootstrap::BUNDLE_SIGNER_REVOKED,
            ryeos_core_tools::actions::doctor::FAIL,
            serde_json::json!({
                "bundle": bundle.name,
                "signer_fingerprint": signer.map(|signer| signer.fingerprint.as_str()),
                // `signer_revoked`: the node's trust registry revoked the key.
                // `principal_key_revoked`: a pinned principal record did.
                "revoked_by": signer.map(|signer| signer.standing_code),
                "code": bundle.code,
                "error": bundle.message,
                "summary": "bundles left out at start because their signer is revoked are reported here",
                "note": "a signer of this bundle has lost standing, so the bundle is not loaded and contributes nothing; remove it with bundle remove, or install a build signed by a key that stands",
            }),
        );
    }
    check(
        "bundle_lane_not_loaded",
        ryeos_core_tools::actions::doctor::FAIL,
        serde_json::json!({
            "bundle": bundle.name,
            "code": bundle.code,
            "error": bundle.message,
            "note": "this publication-lane bundle does not pass what this node admits and is not loaded; remove it with bundle remove and pull the publication again",
        }),
    )
}

fn check(
    name: &str,
    status: &str,
    detail: serde_json::Value,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    ryeos_core_tools::actions::doctor::CheckResult {
        name: name.to_string(),
        status: status.to_string(),
        detail,
    }
}

#[derive(Debug)]
struct IsolationPolicyInspection {
    detail: serde_json::Value,
    status: &'static str,
}

/// The distributions the host floor is met on, for the refusal's words.
const SUPPORTED_DISTROS: &str = "Debian 13 or newer, Ubuntu 26.04, Ubuntu 24.04 with the HWE \
    kernel, Fedora, Arch and Void";

/// A node whose host class needs process scopes runs under a host service, and
/// only runit and systemd have an adapter: refuse where that service is about to be used.
fn require_host_service_adapter_for_node(app_root: &std::path::Path) -> Result<()> {
    let init = lillux::host_floor::init_system();
    if init.has_host_service_adapter() {
        return Ok(());
    }
    let runtime = ryeos_node_runtime::engine_init::load_locked_registered_isolation(app_root)?;
    if matches!(
        runtime.inspection().process_scopes,
        ryeos_engine::isolation::IsolationProcessScopePolicy::Required { .. }
    ) {
        return Err(host_service_init_unsupported(init));
    }
    Ok(())
}

fn host_service_init_unsupported(init: lillux::host_floor::InitSystem) -> anyhow::Error {
    anyhow::anyhow!(
        "host_service_init_unsupported: this host's init system ({}) has no host-service adapter; \
         only runit and systemd have one; fix: run the node on a runit or systemd host, or \
         inside a container initialize with `--host-class hosted`",
        init.name()
    )
}

fn require_host_floor() -> Result<()> {
    lillux::host_floor::judge(&lillux::host_floor::observe())
        .map_err(|refused| anyhow::anyhow!(host_floor_refusal_line(&refused)))
}

/// The host-floor refusal as one line: what is missing, the fix, and the
/// distributions that are tested.
fn host_floor_refusal_line(refused: &lillux::host_floor::HostFloorRefused) -> String {
    format!(
        "{refused}; fix: {} (tested and promised: {SUPPORTED_DISTROS})",
        refused.fix()
    )
}

/// The line a setup step ends with: `next: <exact command>`, then what it does.
fn next_line(command: &str, does: Option<&str>) -> String {
    match does {
        Some(does) => format!("next: {command}  ({does})"),
        None => format!("next: {command}"),
    }
}

/// A path as one shell word, quoted only where a shell would split or expand it.
fn shell_word(path: &std::path::Path) -> String {
    let text = path.display().to_string();
    let plain = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+".contains(c));
    if plain {
        text
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

/// After a start, the next step is the workspace. An app root named on the
/// command line is carried in the environment, which `ryeos tui` reads.
fn next_after_start(app_root: Option<&std::path::Path>) -> String {
    let command = match app_root {
        Some(root) => format!("RYEOS_APP_ROOT={} ryeos tui", shell_word(root)),
        None => "ryeos tui".to_owned(),
    };
    next_line(&command, Some("open the workspace"))
}

/// After host setup, the next step is the start of that node.
fn next_after_host_setup(app_root: Option<&std::path::Path>) -> String {
    let command = match app_root {
        Some(root) => format!("ryeos start --app-root {}", shell_word(root)),
        None => "ryeos start".to_owned(),
    };
    next_line(&command, None)
}

/// The doctor row for the host floor: what was found, and the refusal if the
/// host is below it.
fn host_floor_check(
    facts: &lillux::host_floor::HostFloorFacts,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, OK};
    let found = serde_json::json!({
        "kernel": lillux::host_floor::kernel_release(),
        "kernel_floor": lillux::host_floor::KERNEL_FLOOR,
        "glibc_floor": lillux::host_floor::GLIBC_FLOOR.to_string(),
        "glibc": facts.glibc.map(|version| version.to_string()),
        "init_system": lillux::host_floor::init_system().name(),
    });
    match lillux::host_floor::judge(facts) {
        Ok(()) => check("host_floor", OK, found),
        Err(refused) => {
            let mut detail = found;
            detail["code"] = refused.code().into();
            detail["error"] = refused.to_string().into();
            detail["fix"] = refused.fix().into();
            check("host_floor", FAIL, detail)
        }
    }
}

/// Doctor row for a pending upgrade: OK when `ryeos node upgrade --dry-run`
/// would change nothing; otherwise WARN with the first finding and the cure.
async fn upgrade_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{OK, WARN};
    // An apply by another process is between its steps: the node is half
    // upgraded, and what a plan would say now is not the apply's last word.
    match ryeos_node::upgrade_lock::upgrade_in_progress_elsewhere(app_root) {
        Ok(Some(held)) => {
            return check(
                "upgrade",
                WARN,
                serde_json::json!({
                    "code": held.code(),
                    "reason": "an upgrade apply is in progress",
                    "pid": held.pid,
                    "steps_done": held.steps_done,
                    "fix": "wait for `ryeos node upgrade --confirm` to finish, then run `ryeos node doctor` again",
                }),
            );
        }
        Ok(None) => {}
        Err(error) => {
            return check(
                "upgrade",
                WARN,
                serde_json::json!({ "error": format!("{error:#}") }),
            );
        }
    }
    let pending = match LocalLifecycleEnv::load(Some(app_root.to_path_buf())) {
        Ok(env) => {
            crate::node_upgrade::pending_upgrade(&env, crate::node_upgrade::UpgradeCheck::Doctor)
                .await
        }
        Err(error) => Err(error),
    };
    match pending {
        Ok(None) => check("upgrade", OK, serde_json::json!({})),
        Ok(Some(finding)) => check(
            "upgrade",
            WARN,
            serde_json::json!({
                "title": finding.title,
                "reason": finding.reason,
                "fix": crate::node_upgrade::dry_run_command(app_root),
            }),
        ),
        Err(error) => check(
            "upgrade",
            WARN,
            serde_json::json!({
                "error": format!("{error:#}"),
                "fix": crate::node_upgrade::dry_run_command(app_root),
            }),
        ),
    }
}

/// Doctor row for the operator sections a policy replacement reset to the
/// shipped value. A recorded section is listed until the operator applies a
/// value of their own again with `ryeos node policy-apply` (the generation
/// holds the section as operator-applied with a body other than the shipped
/// one) or accepts the shipped value as it is now with
/// `policy-apply --accept-shipped` (an acceptance names the digest of the
/// shipped value now, so a changed shipped value lists the section again).
fn unreapplied_sections_check(
    app_root: &std::path::Path,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    unreapplied_sections_check_from(app_root, None)
}

/// The row, reading the shipped profile from `source` (else the bundle tree
/// beside the running binary).
fn unreapplied_sections_check_from(
    app_root: &std::path::Path,
    source: Option<PathBuf>,
) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{NA, OK, WARN};
    const ROW: &str = "operator_sections_not_reapplied";
    let inspect = || -> Result<Option<Vec<ryeos_node::unreapplied_sections::PendingSection>>> {
        let Some(record) = ryeos_node::unreapplied_sections::load_not_reapplied(app_root)? else {
            return Ok(None);
        };
        let acceptances = ryeos_node::unreapplied_sections::load_acceptances(app_root)?;
        let bodies = crate::node_upgrade::current_section_bodies(app_root, source)?;
        ryeos_node::unreapplied_sections::pending_sections(
            &record,
            acceptances.as_ref(),
            &bodies.installed,
            bodies.operator_sections.as_ref(),
            &bodies.shipped,
        )
        .map(Some)
    };
    match inspect() {
        Ok(None) => check(
            ROW,
            NA,
            serde_json::json!({ "note": "no upgrade has reset an operator-applied section" }),
        ),
        Ok(Some(pending)) if pending.is_empty() => check(ROW, OK, serde_json::json!({})),
        Ok(Some(pending)) => check(
            ROW,
            WARN,
            serde_json::json!({
                "sections": pending,
                "fix": "for each section, either apply your own policy again with `ryeos node policy-apply <section> <source.yaml>`, or accept the shipped value with `ryeos node policy-apply --accept-shipped <section>`",
            }),
        ),
        Err(error) => check(
            ROW,
            WARN,
            serde_json::json!({ "error": format!("{error:#}") }),
        ),
    }
}

/// Compile the node's signed policy generation as the daemon does.
fn node_policy_check(app_root: &std::path::Path) -> ryeos_core_tools::actions::doctor::CheckResult {
    use ryeos_core_tools::actions::doctor::{FAIL, OK};
    match crate::node_descriptors::load_verified_policy_snapshot(app_root) {
        Ok(snapshot) => check(
            "node_policy",
            OK,
            serde_json::json!({
                "generation_digest": snapshot.generation_digest(),
                "section_schemas": node_policy_section_schemas(),
            }),
        ),
        Err(error) => check(
            "node_policy",
            FAIL,
            node_policy_failure_detail(app_root, error),
        ),
    }
}

/// The schema numbers this build reads for each node-policy section, by
/// section name: the schema set the node runs, as its own build states it.
/// A section whose body carries no schema lists none.
fn node_policy_section_schemas() -> serde_json::Value {
    let table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
    serde_json::Value::Object(
        table
            .sections()
            .map(|section| {
                (
                    section.name().to_owned(),
                    serde_json::json!(section.accepted_schemas()),
                )
            })
            .collect(),
    )
}

/// The finding for a section stored at a schema this release no longer reads:
/// the section, the stored and required schemas, and the exact command.
/// `error` must already carry the node's own profile and host class.
fn stale_section_schema_detail(error: &anyhow::Error) -> Option<serde_json::Value> {
    use ryeos_node_runtime::node_policy::generation::NodePolicySectionSchemaStale;
    let stale = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<NodePolicySectionSchemaStale>())?;
    let command = stale.cure_command();
    Some(serde_json::json!({
        "code": "node_policy_section_schema_stale",
        "section": stale.section,
        "stored_schema": stale.stored,
        "required_schema": stale.required,
        "operator_applied_or_unrecorded": stale.reset_section_needed,
        "command": command,
        "error": format!("{error:#}"),
        "fix": format!("stop the daemon, then run: {command}"),
    }))
}

/// A generation missing a newly required section gets its typed code and the
/// replacement that cures it; any other failure is reported as it is.
fn node_policy_failure_detail(
    app_root: &std::path::Path,
    error: anyhow::Error,
) -> serde_json::Value {
    let error = ryeos_node::name_policy_generation_cure(app_root, error);
    let mut detail = node_policy_cause_detail(&error);
    // The recorded substrate identity is what a reset's refusal names. It is
    // shown for comparison only: the reset never reads it as the digest.
    if let (Ok(recorded), Some(object)) = (
        ryeos_node::load_recorded_substrate_identity(app_root),
        detail.as_object_mut(),
    ) {
        object.insert(
            "recorded_substrate_identity_unverified".to_owned(),
            serde_json::json!({
                "image_digest": recorded.image_digest,
                "protocol": recorded.protocol,
                "compare_with": "the digest of the release image being installed",
            }),
        );
    }
    detail
}

fn node_policy_cause_detail(error: &anyhow::Error) -> serde_json::Value {
    use ryeos_node_runtime::node_policy::generation::{
        NodePolicySectionsMissing, POLICY_GENERATION_RESET_COMMAND,
    };
    if let Some(detail) = stale_section_schema_detail(error) {
        return detail;
    }
    match error
        .chain()
        .find_map(|cause| cause.downcast_ref::<NodePolicySectionsMissing>())
    {
        Some(missing) => serde_json::json!({
            "code": "node_policy_section_missing",
            "sections": missing.sections,
            "error": format!("{error:#}"),
            "fix": format!(
                "stop the daemon, then run: {POLICY_GENERATION_RESET_COMMAND}"
            ),
        }),
        None => serde_json::json!({
            "error": format!("{error:#}"),
            "fix": "publish a complete valid `.ryeos/node/policies/` generation; then run `ryeos node doctor` again",
        }),
    }
}

fn inspect_isolation_policy(app_root: &std::path::Path) -> Result<IsolationPolicyInspection> {
    use ryeos_engine::isolation::IsolationMode;

    let runtime = ryeos_node_runtime::engine_init::load_locked_registered_isolation(app_root)?;
    let inspection = runtime.inspection();
    let enforced = runtime.mode() == IsolationMode::Enforce;
    let open_files_status = match (enforced, inspection.limits.open_files) {
        (false, _) => "inactive",
        (true, None) => "not_configured",
        (true, Some(_)) => "enforced_on_spawn",
    };
    let (status, advice) = isolation_mode_advice(enforced);
    let mut detail = serde_json::json!({
        "policy": runtime.source(),
        "version": runtime.version(),
        "mode": runtime.mode(),
        "host_direct": inspection.host_direct,
        "policy_digest": runtime.digest(),
        "backend": inspection.backend,
        "backend_status": inspection.backend.status,
        "filesystem": inspection.filesystem,
        "network": inspection.network,
        "environment": inspection.environment,
        "limits": inspection.limits,
        "limit_enforcement": {
            "open_files": {
                "configured": inspection.limits.open_files,
                "status": open_files_status,
                "runtime_mechanism": if enforced && inspection.limits.open_files.is_some() {
                    Some("RLIMIT_NOFILE (installed before exec; spawn fails closed on error)")
                } else {
                    None
                }
            },
            "captured_output": {
                "stdout_bytes": inspection.limits.stdout_bytes,
                "stderr_bytes": inspection.limits.stderr_bytes,
                "status": "enforced_while_draining",
                "runtime_mechanism": "bounded stdout/stderr retention with continued draining and workload termination on overflow",
            },
            "verified_artifacts": {
                "file_bytes": inspection.limits.verified_artifact_file_bytes,
                "total_bytes": inspection.limits.verified_artifact_total_bytes,
                "files": inspection.limits.verified_artifact_files,
                "status": if enforced { "enforced_on_materialization" } else { "inactive" },
                "runtime_mechanism": if enforced {
                    Some("metadata/read caps plus synchronized per-runtime file and byte accounting")
                } else {
                    None
                }
            }
        },
    });
    if let (Some(advice), Some(object)) = (advice, detail.as_object_mut()) {
        object.insert("warning".to_owned(), advice.warning.into());
        object.insert("fix".to_owned(), advice.fix.into());
    }
    Ok(IsolationPolicyInspection { detail, status })
}

struct IsolationAdvice {
    warning: &'static str,
    fix: &'static str,
}

/// The doctor status for an isolation lane, and what a disabled lane means.
/// Disabled is not a healthy state: it is an operator's explicit choice that
/// leaves every run unconfined, so it warns.
fn isolation_mode_advice(enforced: bool) -> (&'static str, Option<IsolationAdvice>) {
    use ryeos_core_tools::actions::doctor::{OK, WARN};
    if enforced {
        return (OK, None);
    }
    (
        WARN,
        Some(IsolationAdvice {
            warning: "isolation is disabled: runs execute as the daemon user, can read the operator key on the volume and write any `.ryeos/` path, and the live-run floors hold only under an enforced lane",
            fix: "re-initialize on a host class with an enforced lane (for example `--host-class local`), or cut a policy generation whose host class has `mode: enforce`; `--host-class local_unconfined` is the explicit opt-out that keeps this state",
        }),
    )
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos start",
    about = "Bring the local node runtime online",
    no_binary_name = true
)]
struct StartArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Persist this TCP endpoint if the node is stopped, then start it.
    #[arg(long)]
    bind: Option<SocketAddr>,

    /// Persist this local lifecycle endpoint if the node is stopped, then start it.
    #[arg(long)]
    uds_path: Option<PathBuf>,
}

/// Apply the signed offline operations waiting for a node, before this start
/// asks whether the node is inhibited.
///
/// `ryeos start` refuses an inhibited node before it spawns `ryeosd` (a
/// supervisor would otherwise relaunch the refusing daemon in a tight loop),
/// so a request that clears the inhibition would never reach the application
/// the daemon runs at the top of its own startup. Starts driven by a
/// supervisor or an entrypoint spawn `ryeosd` directly and apply there; this
/// is the same application, run in process, so both routes behave alike. A
/// running node holds the state lock, which skips it quietly, and nothing
/// here can stop the start: an error is reported and the start goes on to its
/// own checks.
fn apply_offline_operations_before_start(app_root: Option<PathBuf>, console: &crate::tty::Console) {
    let Ok(config) = ryeos_node::NodeConfig::load_local(app_root) else {
        return;
    };
    if let Err(error) = ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(&config.app_root) {
        let _ = console.warning(&crate::tty::Diagnostic::warning(
            format!("offline-operations: not applied: {error:#}"),
            "wait for the upgrade to finish, then run `ryeos start` again; the queued \
             operations apply then",
        ));
        return;
    }
    let options = ryeos_node::offline_operation::ApplyOptions {
        lock_timeout: std::time::Duration::from_millis(200),
        ..Default::default()
    };
    let host = crate::offline_apply::CliHost::new();
    match ryeos_node::offline_operation::apply_with_options(&config.app_root, &host, &options) {
        Ok(report) if report.skipped.is_some() => {}
        Ok(report) => {
            for line in report.log_lines() {
                if !line.starts_with("offline-operations: fact ") {
                    let _ = console.info(&crate::tty::Diagnostic::info(line));
                }
            }
        }
        Err(error) => {
            let _ = console.warning(&crate::tty::Diagnostic::warning(
                format!("offline-operations: not applied: {error:#}"),
                "the start goes ahead and the operations stay queued for the next one; run \
                 `ryeos node doctor` if this repeats",
            ));
        }
    }
}

/// The refusals `ryeos start` gives before it launches a node: a half-applied
/// upgrade, and a node that needs the upgrade. Read-only, so a command that
/// would stop a node and then start it can ask first, instead of taking down a
/// node the start will refuse.
pub(crate) async fn refuse_start_if_blocked(
    app_root: Option<PathBuf>,
    console: &crate::tty::Console,
) -> Result<()> {
    let config = ryeos_node::NodeConfig::load_local(app_root.clone())?;
    ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(&config.app_root)?;
    let env = LocalLifecycleEnv::load(app_root)?;
    if let Some(refusal) = crate::node_upgrade::upgrade_required(&env).await? {
        return Err(crate::node_upgrade::report_refusal(console, &refusal));
    }
    Ok(())
}

pub(crate) async fn run_start_command(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<StartArgs>(argv, console)? else {
        return Ok(());
    };
    // A half-applied upgrade leaves the node between its steps: no start.
    let config = ryeos_node::NodeConfig::load_local(args.app_root.clone())?;
    ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(&config.app_root)?;
    // Operator-signed requests queued for start apply first: one of them may
    // be the cure for what the check below would find.
    apply_offline_operations_before_start(args.app_root.clone(), console);
    let next = next_after_start(args.app_root.as_deref());
    let env = LocalLifecycleEnv::load(args.app_root.clone())?;
    // The same read-only check as `ryeos node upgrade --dry-run`, before the
    // daemon launches: a node that needs the upgrade is refused once, with the
    // one cure, instead of failing later on whichever stale piece the daemon
    // meets first.
    if let Some(refusal) = crate::node_upgrade::upgrade_required(&env).await? {
        return Err(crate::node_upgrade::report_refusal(console, &refusal));
    }
    require_host_service_adapter_for_node(&env.config().app_root)?;
    let controller = LifecycleController::from_env(env);
    let endpoints = ryeos_node::StartEndpointConfiguration {
        bind: args.bind,
        uds_path: args.uds_path,
    };
    let mut progress = crate::tty::LifecycleProgress::new(
        crate::tty::LifecycleProgressAction::Boot,
        console.capabilities(),
    );
    let report = match progress.as_mut() {
        Some(progress) => {
            controller
                .start_with_endpoint_configuration(endpoints, Some(progress))
                .await
        }
        None => {
            controller
                .start_with_endpoint_configuration(endpoints, None)
                .await
        }
    }
    .context("ryeos start failed")?;
    warn_if_last_capacity_incarnation(console, &report)?;
    if let Some(progress) = progress {
        progress.finish_start(&report)?;
        warn_if_stale_daemon(console, &report.status)?;
        console.text(&next)?;
        return Ok(());
    }
    if report.already_running {
        let status = crate::tty::StatusBanner::new(crate::tty::Tone::Good, "RUNNING");
        console.status(&status)?;
        warn_if_stale_daemon(console, &report.status)?;
    } else {
        let status = crate::tty::StatusBanner::new(crate::tty::Tone::Good, "STARTED");
        console.status(&status)?;
    }
    render_lifecycle_status(console, &report.status)?;
    console.text(&next)?;
    Ok(())
}

/// Warn when this start launched the node on its epoch's last native-capacity
/// incarnation: the next start is refused until the operator re-issues.
fn warn_if_last_capacity_incarnation(
    console: &crate::tty::Console,
    report: &ryeos_node::StartReport,
) -> Result<()> {
    if report.already_running {
        return Ok(());
    }
    let LifecycleStatus::Running {
        capacity: Some(capacity),
        ..
    } = &report.status
    else {
        return Ok(());
    };
    if capacity.incarnations_remaining != 0 {
        return Ok(());
    }
    let diagnostic = crate::tty::Diagnostic::warning(
        format!(
            "this start used the last native capacity incarnation of epoch {}",
            capacity.epoch
        ),
        "the next start is refused with native_capacity_exhausted; run `ryeos node capacity reissue --reason \"...\"` first",
    );
    console.warning(&diagnostic)?;
    Ok(())
}

/// When `ryeos start` finds a daemon already running, warn loudly if that daemon
/// is an older build than the installed `ryeosd` — the classic footgun where an
/// install replaced the daemon binary on disk but did not cycle the running
/// process, so it keeps holding the state lock and serving stale behavior.
///
/// The querying `ryeos` binary is deliberately not used as a proxy for the
/// installed daemon. Incremental builds and package staging can legitimately
/// relink the CLI and daemon at different revisions even when the on-disk and
/// running daemon artifacts are identical.
///
/// Two independent signals, either of which fires the warning:
///   1. the daemon recorded a different VCS revision (or none — a build from
///      before revisions were tracked is necessarily older);
///   2. the on-disk `ryeosd` is newer than the daemon's own metadata file, which
///      it writes once at startup — i.e. the binary was installed after the
///      daemon started. This catches a rebuild at the same commit, which the
///      revision check alone cannot see.
fn warn_if_stale_daemon(console: &crate::tty::Console, status: &LifecycleStatus) -> Result<()> {
    let LifecycleStatus::Running { metadata, .. } = status else {
        return Ok(());
    };
    let installed_revision = installed_ryeosd_revision();

    let revision_skew =
        is_revision_skew(metadata.revision.as_deref(), installed_revision.as_deref());
    let binary_is_newer = ryeosd_installed_after_daemon_started(metadata);

    if !revision_skew && !binary_is_newer {
        return Ok(());
    }
    let mut diagnostic = crate::tty::Diagnostic::warning(
        "the running daemon does not match the installed daemon binary",
        "run `ryeos stop && ryeos start`",
    );
    diagnostic.context = vec![
        format!(
            "running revision {}",
            metadata.revision.as_deref().unwrap_or("unknown")
        ),
        format!(
            "installed daemon revision {}",
            installed_revision.as_deref().unwrap_or("unknown")
        ),
        "newly installed changes do not take effect while the old daemon holds the state lock"
            .to_string(),
    ];
    console.warning(&diagnostic)?;
    Ok(())
}

/// Whether the running daemon's recorded revision differs from the installed
/// daemon artifact. If the installed artifact cannot report a revision, the
/// revision signal is unavailable and the independent mtime signal remains.
fn is_revision_skew(recorded: Option<&str>, installed: Option<&str>) -> bool {
    match installed.filter(|revision| *revision != "unknown") {
        Some(installed) => recorded != Some(installed),
        None => false,
    }
}

/// Read build provenance from the installed `ryeosd` sibling without opening
/// node state. `ryeosd build-info` exits before configuration or state loading.
/// Any failure leaves revision comparison unavailable; lifecycle diagnostics
/// remain best-effort and still retain the independent binary-mtime signal.
fn installed_ryeosd_revision() -> Option<String> {
    let ryeosd = sibling_ryeosd_path()?;
    // Through Lillux's process creation, so a lock this process holds or
    // re-takes on another thread is never copied into an unbarriered fork.
    let result = lillux::run(lillux::SubprocessRequest {
        cmd: ryeosd.to_str()?.to_owned(),
        argv0: None,
        args: vec!["build-info".to_owned(), "--revision".to_owned()],
        cwd: None,
        envs: Vec::new(),
        stdin_data: None,
        timeout: INSTALLED_REVISION_TIMEOUT_SECONDS,
        limits: Some(lillux::SubprocessLimits {
            max_stdout_bytes: Some(INSTALLED_REVISION_OUTPUT_BYTES),
            max_stderr_bytes: Some(INSTALLED_REVISION_OUTPUT_BYTES),
            ..lillux::SubprocessLimits::default()
        }),
        inherited_fds: Vec::new(),
        inherited_fd_mappings: Vec::new(),
        supervised_status: None,
    });
    if !result.success {
        return None;
    }
    parse_installed_revision(result.stdout.as_bytes())
}

/// How long the installed daemon binary may take to print its revision.
const INSTALLED_REVISION_TIMEOUT_SECONDS: f64 = 10.0;
/// The most output read from that call; a revision is far shorter.
const INSTALLED_REVISION_OUTPUT_BYTES: u64 = 4096;

fn parse_installed_revision(stdout: &[u8]) -> Option<String> {
    const MAX_REVISION_BYTES: usize = 128;
    if stdout.len() > MAX_REVISION_BYTES {
        return None;
    }
    let revision = std::str::from_utf8(stdout).ok()?.trim();
    if revision.is_empty()
        || revision == "unknown"
        || !revision.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return None;
    }
    Some(revision.to_string())
}

fn sibling_ryeosd_path() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()?
        .parent()
        .map(|directory| directory.join("ryeosd"))
        .filter(|path| path.is_file())
}

/// True when the on-disk `ryeosd` (sibling of this `ryeos` binary) has a newer
/// mtime than the daemon's `daemon.json`, which is written once when the daemon
/// starts. Any failure to resolve either path or its mtime returns false — a
/// best-effort diagnostic must never block or mislead `start`.
fn ryeosd_installed_after_daemon_started(metadata: &ryeos_node::DaemonMetadata) -> bool {
    let Some(ryeosd) = sibling_ryeosd_path() else {
        return false;
    };
    let daemon_json = ryeos_node::DaemonMetadata::path(&metadata.app_root);
    let mtime = |p: &std::path::Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    match (mtime(&ryeosd), mtime(&daemon_json)) {
        (Some(binary), Some(started)) => binary > started,
        _ => false,
    }
}

// ── ryeos stop ──────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "ryeos stop",
    about = "Gracefully stop the local node runtime",
    no_binary_name = true
)]
struct StopArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// Fall back to signaling the confirmed live ryeosd process if graceful shutdown times out.
    #[arg(long)]
    force: bool,

    /// How long to wait for the node to stop, in seconds. Defaults to 10; at
    /// most 600.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=600))]
    timeout_secs: Option<u64>,
}

pub(crate) async fn run_stop_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<StopArgs>(argv, console)? else {
        return Ok(());
    };
    let mut options = StopOptions {
        force: args.force,
        ..StopOptions::default()
    };
    if let Some(secs) = args.timeout_secs {
        options.timeout = std::time::Duration::from_secs(secs);
    }
    let mut progress = crate::tty::LifecycleProgress::new(
        crate::tty::LifecycleProgressAction::Shutdown,
        console.capabilities(),
    );
    let app_root = LocalLifecycleEnv::selected_app_root(args.app_root)?;
    let report = match LocalLifecycleEnv::load(Some(app_root.clone())) {
        Ok(env) => {
            let controller = LifecycleController::from_env(env);
            match progress.as_mut() {
                Some(progress) => controller.stop_with_progress(options, progress).await,
                None => controller.stop(options).await,
            }
        }
        Err(config_error) => {
            ryeos_node::stop::stop_supervised_with_invalid_config(&app_root, options.timeout)
                .await
                .with_context(|| {
                    format!(
                        "node bootstrap configuration is invalid ({config_error:#}); supervised inhibition failed"
                    )
                })
        }
    }
    .context("ryeos stop failed")?;
    if let Some(progress) = progress {
        progress.finish_stop(&report)?;
        return Ok(());
    }
    if report.already_stopped {
        let status = crate::tty::StatusBanner::new(crate::tty::Tone::Good, "ALREADY STOPPED");
        console.status(&status)?;
    } else {
        let status = crate::tty::StatusBanner::new(crate::tty::Tone::Good, "STOPPED");
        console.status(&status)?;
    }
    render_lifecycle_status(console, &report.status)?;
    Ok(())
}

fn local_env(app_root: Option<PathBuf>) -> Result<LocalLifecycleEnv> {
    LocalLifecycleEnv::load(app_root)
}

fn render_lifecycle_status(console: &crate::tty::Console, status: &LifecycleStatus) -> Result<()> {
    let mut banner = match status {
        LifecycleStatus::NotInitialized { diagnostics } => {
            let mut banner = crate::tty::StatusBanner::new(
                crate::tty::Tone::Warn,
                "NOT INITIALIZED — RUN: RYEOS INIT",
            );
            banner
                .rows
                .push(crate::tty::Row::key_value("detail", &diagnostics.message));
            banner
        }
        LifecycleStatus::Stopped {
            app_root,
            capacity,
            capacity_error,
        } => {
            let mut banner = crate::tty::StatusBanner::new(
                crate::tty::Tone::Neutral,
                "INITIALIZED, STOPPED — RUN: RYEOS START",
            );
            banner.rows.push(crate::tty::Row::key_value(
                "app root",
                app_root.display().to_string(),
            ));
            for (key, value) in ryeos_node::status::capacity_status_rows(
                capacity.as_ref(),
                capacity_error.as_deref(),
            ) {
                banner.rows.push(crate::tty::Row::key_value(key, value));
            }
            banner
        }
        LifecycleStatus::Running {
            metadata,
            ready_at,
            capacity,
            capacity_error,
            service_window,
            ..
        } => {
            let mut banner = crate::tty::StatusBanner::new(crate::tty::Tone::Good, "RUNNING");
            for (key, value) in ryeos_node::status::capacity_status_rows(
                capacity.as_ref(),
                capacity_error.as_deref(),
            ) {
                banner.rows.push(crate::tty::Row::key_value(key, value));
            }
            for (key, value) in
                ryeos_node::status::service_window_status_rows(service_window.as_ref())
            {
                banner.rows.push(crate::tty::Row::key_value(key, value));
            }
            if let Some(pid) = metadata.pid {
                banner
                    .rows
                    .push(crate::tty::Row::key_value("pid", pid.to_string()));
            }
            if let Some(bind) = &metadata.bind {
                banner
                    .rows
                    .push(crate::tty::Row::key_value("url", format!("http://{bind}")));
            }
            if let Some(socket) = &metadata.uds_path {
                banner.rows.push(crate::tty::Row::key_value(
                    "socket",
                    socket.display().to_string(),
                ));
            }
            banner
                .rows
                .push(crate::tty::Row::key_value("ready since", ready_at));
            banner
        }
        LifecycleStatus::Stale { diagnostics, .. } => {
            let mut banner =
                crate::tty::StatusBanner::new(crate::tty::Tone::Warn, "STALE DAEMON METADATA");
            banner.detail = Some(diagnostics.message.clone());
            banner
        }
        LifecycleStatus::Unresponsive {
            metadata,
            diagnostics,
        } => {
            let mut banner = crate::tty::StatusBanner::new(
                crate::tty::Tone::Danger,
                "LIVE DAEMON CONTROL IS UNUSABLE",
            );
            banner.detail = Some(diagnostics.message.clone());
            if let Some(pid) = metadata.pid {
                banner
                    .rows
                    .push(crate::tty::Row::key_value("pid", pid.to_string()));
            }
            banner.rows.push(crate::tty::Row::text(
                "retry if busy, otherwise inspect or stop it (do not start a second daemon)",
            ));
            banner
        }
        LifecycleStatus::Starting {
            metadata, startup, ..
        } => {
            let pid = metadata.pid.unwrap_or_default();
            let mut banner = crate::tty::StatusBanner::new(
                crate::tty::Tone::Accent,
                format!(
                    "STARTING — DAEMON (PID {pid}) IS IN {}",
                    startup.phase.as_str()
                ),
            );
            if let Some(started_at) = &metadata.started_at {
                banner
                    .rows
                    .push(crate::tty::Row::key_value("since", started_at));
            }
            banner.rows.push(crate::tty::Row::key_value(
                "elapsed",
                format!("{}ms", startup.elapsed_ms),
            ));
            if let (Some(done), Some(total)) = (startup.chains_done, startup.chains_total) {
                banner.rows.push(crate::tty::Row::key_value(
                    "chains",
                    format!("{done}/{total}"),
                ));
            }
            if let Some(message) = &startup.message {
                banner
                    .rows
                    .push(crate::tty::Row::key_value("detail", message));
            }
            banner
                .rows
                .push(crate::tty::Row::text("wait for readiness"));
            banner
        }
        LifecycleStatus::Failed { metadata, startup } => {
            let pid = metadata.pid.unwrap_or_default();
            let mut banner = crate::tty::StatusBanner::new(
                crate::tty::Tone::Danger,
                format!("FAILED — DAEMON (PID {pid}) COULD NOT START"),
            );
            banner
                .rows
                .push(crate::tty::Row::key_value("phase", startup.phase.as_str()));
            banner.rows.push(crate::tty::Row::key_value(
                "error",
                startup
                    .error
                    .as_deref()
                    .unwrap_or("unknown startup failure"),
            ));
            banner.rows.push(crate::tty::Row::text(
                "run `ryeos stop` after inspecting the error",
            ));
            banner
        }
    };
    if matches!(status, LifecycleStatus::Running { .. }) {
        banner.tone = crate::tty::Tone::Good;
    }
    console.status(&banner)?;
    Ok(())
}

// ── Helpers ──────────────────────────────────────────────────────────

/// Parse argv with clap, but treat `--help` / `--version` as a successful
/// exit (print to stdout, exit 0) rather than an error. Other parse
/// failures are mapped to anyhow errors that propagate as `CliError::Local`.
///
/// This direct process exit is acceptable for one-shot CLI dispatch. It must be
/// converted to a returned outcome before extracting an in-process command core.
pub(crate) fn parse_or_render_help<P: Parser>(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<Option<P>> {
    use clap::error::ErrorKind;
    match P::try_parse_from(argv) {
        Ok(p) => Ok(Some(p)),
        Err(e) => match e.kind() {
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                let s = e.render().to_string();
                console.text(&s)?;
                Ok(None)
            }
            _ => Err(LifecycleUsage(e.to_string()).into()),
        },
    }
}

/// The fix when a command that reads the node's own health cannot run.
const APP_ROOT_FIX: &str = "check that the app root names the node you mean (RYEOS_APP_ROOT or \
                            --app-root), then retry";

/// The app root the CLI acts on when none is given: the engine's one
/// resolution (`RYEOS_APP_ROOT`, else the platform default; a test build
/// never resolves the platform default).
fn default_app_root() -> PathBuf {
    ryeos_engine::roots::app_root().expect("could not determine XDG data directory")
}

fn parse_binding_ref(value: &str) -> Result<ryeos_app::node_config::coherence::BindingRef> {
    ryeos_app::node_config::coherence::BindingRef::parse(value)
}

fn policy_carry_choices(
    keep: &[String],
    reset: &[String],
) -> ryeos_node_runtime::node_policy::generation::PolicyCarryChoices {
    ryeos_node_runtime::node_policy::generation::PolicyCarryChoices {
        keep: keep.iter().cloned().collect(),
        reset: reset.iter().cloned().collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    fn development_signing_key() -> lillux::crypto::Ed25519SigningKey {
        lillux::crypto::load_signing_key(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../.dev-keys/PUBLISHER_DEV.pem")
                .canonicalize()
                .unwrap(),
        )
        .unwrap()
    }

    /// A node root with one registered bundle signed by `bundle_signer`, with
    /// `bundle_signer` and the development key pinned as bundle publishers.
    fn node_with_bundle_signed_by(
        bundle_signer: &lillux::crypto::Ed25519SigningKey,
    ) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        for key in [bundle_signer.clone(), development_signing_key()] {
            ryeos_engine::test_support::pin_signer(
                root.path(),
                &key.public_key(),
                "fixture",
                ryeos_engine::trust::SignerRole::Publisher,
                ryeos_engine::trust::SignerScope::everywhere(),
            );
        }
        let bundle = root.path().join(".ryeos/bundles/core");
        std::fs::create_dir_all(bundle.join(".ryeos")).unwrap();
        std::fs::write(
            bundle.join(".ryeos/manifest.yaml"),
            lillux::signature::sign_content("name: core\n", bundle_signer, "#", None),
        )
        .unwrap();
        let node_key = lillux::crypto::load_signing_key(
            &root.path().join(".ryeos/node/identity/private_key.pem"),
        )
        .unwrap();
        let registrations = root.path().join(".ryeos/node/bundles");
        std::fs::create_dir_all(&registrations).unwrap();
        let body = serde_json::json!({ "kind": "node", "path": bundle });
        std::fs::write(
            registrations.join("core.yaml"),
            lillux::signature::sign_content(
                &serde_yaml::to_string(&body).unwrap(),
                &node_key,
                "#",
                None,
            ),
        )
        .unwrap();
        root
    }

    #[test]
    fn the_doctor_row_lists_the_schemas_this_build_reads_for_every_policy_section() {
        let schemas = node_policy_section_schemas();
        let map = schemas.as_object().unwrap();
        let table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
        assert_eq!(map.len(), table.sections().count());
        assert_eq!(map["self_enrolment"], serde_json::json!([1]));
    }

    #[test]
    fn doctor_lists_every_active_operator_signer_and_no_other() {
        use ryeos_engine::trust::{SignerRecord, SignerRole, SignerScope, SignerStatus};
        let record = |seed: u8, role: SignerRole, status: SignerStatus| {
            SignerRecord::new(
                &lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]).public_key(),
                &format!("signer-{seed}"),
                role,
                SignerScope::everywhere(),
                status,
            )
        };
        let none = super::operator_signers_check(&[record(
            1,
            SignerRole::Publisher,
            SignerStatus::Active,
        )]);
        assert_eq!(none.name, "operator_signers");
        assert_eq!(none.status, ryeos_core_tools::actions::doctor::WARN);
        assert_eq!(none.detail["signers"].as_array().unwrap().len(), 0);

        let row = super::operator_signers_check(&[
            record(2, SignerRole::Operator, SignerStatus::Active),
            record(3, SignerRole::Operator, SignerStatus::Retired),
            record(4, SignerRole::Operator, SignerStatus::Revoked),
            record(5, SignerRole::Publisher, SignerStatus::Active),
        ]);
        assert_eq!(row.status, ryeos_core_tools::actions::doctor::OK, "{row:?}");
        let listed = row.detail["signers"].as_array().unwrap();
        assert_eq!(listed.len(), 1, "{row:?}");
        assert_eq!(listed[0]["label"], "signer-2");
        assert!(
            row.detail["fix"]
                .as_str()
                .unwrap()
                .contains("ryeos trust pin --role operator <key>")
        );
    }

    fn known_public_row(root: &Path) -> ryeos_core_tools::actions::doctor::CheckResult {
        let node_key = ryeos_engine::trust::load_node_verifying_key(root).unwrap();
        let (records, _) = ryeos_engine::trust::load_signer_records_reporting(
            &ryeos_engine::trust::signers_dir(root),
            &node_key,
        )
        .unwrap();
        super::known_public_trust_check(root, &records)
    }

    #[test]
    fn doctor_names_the_development_key_trusted_beside_an_official_signed_bundle() {
        let official = lillux::crypto::Ed25519SigningKey::generate();
        let _official = ryeos_engine::trust::treat_as_official(&lillux::crypto::fingerprint(
            &official.public_key(),
        ));
        let root = node_with_bundle_signed_by(&official);
        let row = known_public_row(root.path());
        assert_eq!(row.name, "known_public_trust");
        assert_eq!(row.status, ryeos_core_tools::actions::doctor::FAIL);
        assert_eq!(row.detail["code"], "known_public_trust_in_mixed_node");
        assert_eq!(
            row.detail["fingerprint"],
            "741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea"
        );
    }

    #[test]
    fn doctor_warns_with_the_development_label_beside_a_third_party_bundle() {
        let third_party = lillux::crypto::Ed25519SigningKey::generate();
        let root = node_with_bundle_signed_by(&third_party);
        let row = known_public_row(root.path());
        assert_eq!(
            row.status,
            ryeos_core_tools::actions::doctor::WARN,
            "{row:?}"
        );
        assert_eq!(
            row.detail["known_public"],
            "741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea"
        );
        assert!(!row.detail["label"].as_str().unwrap().is_empty(), "{row:?}");
        assert_eq!(
            row.detail["third_party_signer"],
            lillux::crypto::fingerprint(&third_party.public_key())
        );
    }

    #[test]
    fn doctor_passes_an_all_development_node() {
        let root = node_with_bundle_signed_by(&development_signing_key());
        let row = known_public_row(root.path());
        assert_eq!(row.status, ryeos_core_tools::actions::doctor::OK, "{row:?}");
    }

    #[test]
    fn the_principals_detail_lists_each_pin_with_its_keys_by_state() {
        use ryeos_engine::trust::{
            PrincipalEventKind, PrincipalPinEntry, principal_record_for_tests,
        };
        let key = |byte: u8| lillux::crypto::Ed25519SigningKey::from_seed(&[byte; 32]);
        let (root, k2, k3) = (key(1), key(2), key(3));
        let record = principal_record_for_tests(
            &root,
            &[
                (PrincipalEventKind::AddKey, &root, &k2),
                (PrincipalEventKind::AddKey, &root, &k3),
                (PrincipalEventKind::RetireKey, &root, &k3),
            ],
        );
        let verified = record.verify().unwrap();
        let entry = PrincipalPinEntry {
            principal: verified.principal().clone(),
            pin_id: "0".repeat(64),
            record: verified.clone(),
        };
        let detail = super::principals_detail(&[entry]);
        let listed = &detail["principals"][0];
        assert_eq!(listed["principal"], record.principal);
        assert_eq!(listed["head_seq"], 3);
        assert_eq!(listed["head_digest"], verified.head_digest());
        assert!(
            listed["head_digest"]
                .as_str()
                .is_some_and(|head| head.starts_with("sha256:")),
            "a printed head is tagged"
        );
        let fp = |key: &lillux::crypto::Ed25519SigningKey| {
            format!(
                "fp:{}",
                lillux::signature::compute_fingerprint(&key.public_key())
            )
        };
        assert_eq!(listed["keys"]["active"].as_array().unwrap().len(), 2);
        assert_eq!(listed["keys"]["retired"][0], fp(&k3));
        assert!(listed["keys"].get("revoked").is_none());
        assert_eq!(
            super::principals_detail(&[])["principals"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn the_registry_pins_row_lists_verified_pins_and_fails_on_an_invalid_record() {
        use ryeos_api::registry_pin::{
            InvalidRegistryPin, RegistryError, RegistryPin, RegistryPinsReport,
        };
        use ryeos_core_tools::actions::doctor::{FAIL, OK};
        let pin = RegistryPin {
            name: "pull-pub".to_owned(),
            url: "https://registry.example".to_owned(),
            node_fingerprint: "ab".repeat(32),
        };
        let row = super::registry_pins_row(&RegistryPinsReport {
            pins: vec![pin.clone()],
            invalid: Vec::new(),
        });
        assert_eq!(row.name, "registry_pins");
        assert_eq!(row.status, OK);
        assert_eq!(row.detail["registries"][0]["name"], "pull-pub");
        assert_eq!(row.detail["registries"][0]["signature"], "verified");

        let row = super::registry_pins_row(&RegistryPinsReport {
            pins: vec![pin],
            invalid: vec![InvalidRegistryPin {
                name: "forged".to_owned(),
                path: "/x/forged.yaml".into(),
                error: RegistryError::PinInvalid {
                    path: "/x/forged.yaml".into(),
                    reason: "not signed".to_owned(),
                },
            }],
        });
        assert_eq!(row.status, FAIL);
        let invalid = &row.detail["invalid_registries"][0];
        assert_eq!(invalid["code"], "registry_pin_invalid");
        assert!(
            invalid["fix"]
                .as_str()
                .unwrap()
                .contains("ryeos registry add"),
            "{invalid}"
        );
        // A node with no registries directory has no pins and passes.
        let app = tempfile::tempdir().unwrap();
        assert_eq!(super::registry_pins_check(app.path()).status, OK);
    }

    #[test]
    fn doctor_lists_every_quarantine_leftover_with_its_path() {
        let app = tempfile::tempdir().unwrap();
        let state = app.path().join(".ryeos").join("state");
        let node = app.path().join(".ryeos").join("node").join("routes");
        let threads = app.path().join("threads").join("t1");
        for dir in [&state, &node, &threads] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let recorded = lillux::quarantine_name(std::ffi::OsStr::new("a.yaml"), 7, 1).unwrap();
        std::fs::write(node.join(&recorded), "q").unwrap();
        let debris = ".ryeos-quarantine.7.2";
        std::fs::write(threads.join(debris), "q").unwrap();
        let row = quarantine_leftovers_check(app.path(), &state);
        assert_eq!(row.status, ryeos_core_tools::actions::doctor::WARN);
        let text = row.detail.to_string();
        assert!(
            text.contains(&recorded.to_string_lossy().to_string()),
            "{text}"
        );
        assert!(text.contains(debris), "{text}");
        assert_eq!(
            row.detail["debris_not_settled"].as_array().unwrap().len(),
            1
        );
        assert_eq!(
            row.detail["settled_at_next_start"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    use super::*;

    #[test]
    fn a_skipped_laned_bundle_is_a_failing_doctor_row_with_its_code_and_the_way_out() {
        let skipped = ryeos_node_runtime::bundle_bootstrap::SkippedLaneBundle {
            name: "pulled".to_owned(),
            code: "publication_lane_never_admitted",
            message:
                "publication_lane_never_admitted: bin/tool is in a native executable directory"
                    .to_owned(),
            signer: None,
        };
        let row = skipped_lane_check(&skipped);
        assert_eq!(row.name, "bundle_lane_not_loaded");
        assert_eq!(row.status, ryeos_core_tools::actions::doctor::FAIL);
        assert_eq!(row.detail["bundle"], "pulled");
        assert_eq!(row.detail["code"], "publication_lane_never_admitted");
        assert!(
            row.detail["error"]
                .as_str()
                .unwrap()
                .starts_with("publication_lane_never_admitted:")
        );
        assert!(
            row.detail["note"]
                .as_str()
                .unwrap()
                .contains("remove it with bundle remove"),
            "{}",
            row.detail
        );
    }

    #[test]
    fn a_bundle_left_out_for_a_signer_without_standing_is_a_failing_row_under_its_code() {
        let skipped = ryeos_node_runtime::bundle_bootstrap::SkippedLaneBundle {
            name: "native-demo".to_owned(),
            code: ryeos_node_runtime::bundle_bootstrap::BUNDLE_SIGNER_REVOKED,
            message: "signer_revoked: signer ab of .ryeos/manifest.yaml".to_owned(),
            signer: Some(ryeos_node_runtime::bundle_bootstrap::SkippedSigner {
                fingerprint: "ab".repeat(32),
                standing_code: "principal_key_revoked",
            }),
        };
        let row = skipped_lane_check(&skipped);
        assert_eq!(row.name, "bundle_signer_revoked");
        assert_eq!(row.status, ryeos_core_tools::actions::doctor::FAIL);
        assert_eq!(row.detail["bundle"], "native-demo");
        assert_eq!(row.detail["code"], "bundle_signer_revoked");
        assert_eq!(row.detail["signer_fingerprint"], "ab".repeat(32));
        assert_eq!(row.detail["revoked_by"], "principal_key_revoked");
        assert!(
            row.detail["summary"].as_str().unwrap().contains(
                "bundles left out at start because their signer is revoked are reported here"
            ),
            "{}",
            row.detail
        );
    }

    #[test]
    fn a_loaded_laned_bundle_is_an_ok_doctor_row_naming_its_provenance_and_a_native_one_has_none() {
        let lane = ryeos_engine::trust::BundleLane::publication(
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            "1.0.0",
        );
        let record = |lane| ryeos_node_runtime::node_config_source::BundleRecord {
            name: "pulled".to_owned(),
            lane,
            path: std::path::PathBuf::from("/b"),
            source_file: std::path::PathBuf::new(),
        };
        let row = lane_marker_check(&record(Some(lane))).expect("a laned bundle has a row");
        assert_eq!(row.name, "bundle_lane:pulled");
        assert_eq!(row.status, ryeos_core_tools::actions::doctor::OK);
        assert_eq!(row.detail["lane"], "publication");
        assert_eq!(row.detail["record_hash"], "b".repeat(64));
        assert!(
            row.detail["note"]
                .as_str()
                .unwrap()
                .contains("not a release")
        );
        assert!(lane_marker_check(&record(None)).is_none());
    }

    #[test]
    fn doctor_reports_retired_bindings_as_failing_with_their_fix() {
        let snapshot = ryeos_app::node_config::NodeConfigSnapshot {
            external_execution: Vec::new(),
            runtime_snapshot_production: Vec::new(),
            guest_runtime_materialization: Vec::new(),
            runtime_snapshot_qualification: Vec::new(),
            bundles: Vec::new(),
            routes: Vec::new(),
            commands: Vec::new(),
            stale_bindings: vec![ryeos_app::node_config::coherence::StaleBinding {
                section: "external_execution".into(),
                id: "w9".into(),
                schema: 19,
                file: "/node/.ryeos/node/external_execution/w9.yaml".into(),
                reason: "signed under retired schema 19".into(),
            }],
        };
        let result = external_bindings_check(std::path::Path::new("/nonexistent"), None, &snapshot);
        assert_eq!(result.status, ryeos_core_tools::actions::doctor::FAIL);
        let stale = &result.detail["stale_bindings"][0];
        assert_eq!(stale["code"], "binding_retired_schema");
        assert_eq!(stale["id"], "w9");
        let fix = stale["fix"].as_str().unwrap();
        assert!(fix.contains("compose it again"));
        assert!(fix.contains("ryeos node external-execution retire external_execution/w9"));
    }

    mod node_journal_doctor {
        use super::*;
        use ryeos_core_tools::actions::doctor::{FAIL, OK};

        fn journal(root: &std::path::Path) -> ryeos_node::node_journal::NodeJournal {
            let key =
                ryeos_engine::roots::RuntimeRoot::new(root.to_path_buf()).node_signing_key_path();
            let node = ryeos_node_runtime::identity::NodeIdentity::create(&key).unwrap();
            ryeos_node::node_journal::NodeJournal::for_app_root(root, node)
        }

        #[test]
        fn a_verifying_journal_is_ok() {
            let root = tempfile::tempdir().unwrap();
            let journal = journal(root.path());
            journal.record_initialized("standard").unwrap();
            let result = node_journal_check_with(journal);
            assert_eq!(result.status, OK, "{:?}", result.detail);
            assert_eq!(result.detail["last_sequence"], 1);
        }

        #[test]
        fn a_journal_that_does_not_verify_fails_and_names_the_refusal() {
            let root = tempfile::tempdir().unwrap();
            let journal = journal(root.path());
            journal.record_initialized("standard").unwrap();
            let record = ryeos_engine::roots::RuntimeRoot::new(root.path().to_path_buf())
                .state()
                .join("node-journal")
                .join(format!("{:020}.json", 1));
            let text = std::fs::read_to_string(&record).unwrap();
            std::fs::write(&record, text.replacen("standard", "tampered", 1)).unwrap();
            let result = node_journal_check_with(journal);
            assert_eq!(result.status, FAIL, "{:?}", result.detail);
            assert!(
                result.detail["note"]
                    .as_str()
                    .unwrap()
                    .contains("journal_write_failed")
            );
        }
    }

    mod sync_apply_quarantine_doctor {
        use super::*;
        use ryeos_app::sync_apply_quarantine_report::{SyncApplyQuarantineEntry, write_report};
        use ryeos_core_tools::actions::doctor::{OK, WARN};

        fn entry(job_id: &str, path: Option<&str>) -> SyncApplyQuarantineEntry {
            SyncApplyQuarantineEntry {
                job_id: job_id.to_owned(),
                code: "journal_unreadable".to_owned(),
                detail: "journal is schema 1".to_owned(),
                quarantined_at: "2026-11-20T00:00:00Z".to_owned(),
                project_path: path.map(|_| "/work/proj".to_owned()),
                transaction_id: path.map(|_| "tx-1".to_owned()),
                transaction_path: path.map(str::to_owned),
            }
        }

        #[test]
        fn ok_without_a_report_and_warns_naming_the_directory_and_the_unrestored_originals() {
            let app = tempfile::TempDir::new().unwrap();
            let state_dir = ryeos_engine::roots::RuntimeRoot::new(app.path().to_path_buf()).state();
            std::fs::create_dir_all(&state_dir).unwrap();
            assert_eq!(sync_apply_quarantine_check(app.path()).status, OK);

            let transaction = "/work/proj/.ryeos/state/project-apply-transactions/tx-1";
            write_report(
                &state_dir,
                vec![
                    entry("project-snapshot-apply:tx-1", Some(transaction)),
                    entry("project-snapshot-apply:bad", None),
                ],
            )
            .unwrap();
            let result = sync_apply_quarantine_check(app.path());
            assert_eq!(result.status, WARN);
            let json = serde_json::to_string(&result.detail).unwrap();
            assert!(json.contains(transaction), "{json}");
            assert!(json.contains("never restored"), "{json}");
            assert!(json.contains("restore them by hand"), "{json}");
            assert!(json.contains("journal_unreadable"), "{json}");
            assert!(
                json.contains("undecodable, so no transaction directory path is known"),
                "{json}"
            );
        }
    }

    mod host_access_doctor {
        use super::*;
        use ryeos_node_runtime::node_policy::sections::host_access::{
            HostAccessContainment, HostAccessGrant, HostAccessOrigin, HostAccessRuntimePin,
            NodeHostAccessPolicy,
        };

        fn signer_key() -> lillux::crypto::Ed25519SigningKey {
            lillux::crypto::Ed25519SigningKey::from_seed(&[7u8; 32])
        }

        fn pinned() -> (ryeos_engine::trust::TrustStore, String) {
            let key = signer_key().public_key();
            let fingerprint = lillux::signature::compute_fingerprint(&key);
            let trust = ryeos_engine::trust::TrustStore::from_signers(vec![
                ryeos_engine::trust::TrustedSigner {
                    fingerprint: fingerprint.clone(),
                    verifying_key: key,
                    label: Some("dev publisher".into()),
                },
            ]);
            (trust, fingerprint)
        }

        fn grant(signer: &str, containment: HostAccessContainment) -> HostAccessGrant {
            HostAccessGrant {
                id: "guarded-cargo".into(),
                item: "tool:ryeos/development/dev-host/guarded-cargo".into(),
                signer: signer.to_owned(),
                source_closure: None,
                runtime: HostAccessRuntimePin {
                    runtime_ref: "tool:ryeos/core/runtimes/python/script".into(),
                    content_hash: "c".repeat(64),
                },
                origins: vec![HostAccessOrigin::Direct],
                host_env: vec!["PATH".into()],
                containment,
            }
        }

        fn row(grants: Vec<HostAccessGrant>) -> ryeos_core_tools::actions::doctor::CheckResult {
            let (trust, _) = pinned();
            let mut lane = ryeos_engine::isolation::IsolationPolicy::disabled_for_authoring();
            lane.host_direct = ryeos_engine::isolation::IsolationHostDirect::OperatorGranted;
            host_access_row(
                &NodeHostAccessPolicy { schema: 1, grants },
                &lane,
                &trust,
                &"e".repeat(64),
            )
        }

        #[test]
        fn doctor_host_access_row_lists_grants() {
            let (_, fingerprint) = pinned();
            let result = row(vec![grant(
                &fingerprint,
                HostAccessContainment::ScopeRequired,
            )]);
            assert_eq!(result.name, "host_access");
            assert_eq!(result.status, ryeos_core_tools::actions::doctor::OK);
            assert_eq!(result.detail["host_direct"], "operator_granted");
            let listed = &result.detail["grants"][0];
            assert_eq!(listed["id"], "guarded-cargo");
            assert_eq!(listed["signer_label"], "dev publisher");
            assert_eq!(listed["containment"], "scope_required");
            assert!(
                result.detail["fix"]
                    .as_str()
                    .unwrap()
                    .contains("host-access")
            );
            let empty = row(Vec::new());
            assert_eq!(empty.status, ryeos_core_tools::actions::doctor::OK);
        }

        #[test]
        fn doctor_host_access_warns_on_group_containment() {
            let (_, fingerprint) = pinned();
            let result = row(vec![grant(
                &fingerprint,
                HostAccessContainment::GroupAllowed,
            )]);
            assert_eq!(result.status, ryeos_core_tools::actions::doctor::WARN);
            assert!(
                result.detail["findings"][0]
                    .as_str()
                    .unwrap()
                    .contains("survive cancel")
            );
        }

        #[test]
        fn doctor_host_access_fails_on_an_unpinned_or_node_signer() {
            let unpinned = row(vec![grant(
                &"f".repeat(64),
                HostAccessContainment::ScopeRequired,
            )]);
            assert_eq!(unpinned.status, ryeos_core_tools::actions::doctor::FAIL);
            assert!(
                unpinned.detail["findings"][0]
                    .as_str()
                    .unwrap()
                    .contains("not pinned")
            );
            let node = row(vec![grant(
                &"e".repeat(64),
                HostAccessContainment::ScopeRequired,
            )]);
            assert_eq!(node.status, ryeos_core_tools::actions::doctor::FAIL);
            assert!(
                node.detail["findings"][0]
                    .as_str()
                    .unwrap()
                    .contains("own key")
            );
        }
    }

    #[test]
    fn a_disabled_isolation_lane_warns_and_names_what_it_means_and_the_fix() {
        use ryeos_core_tools::actions::doctor::{OK, WARN};
        let (status, advice) = isolation_mode_advice(false);
        assert_eq!(status, WARN);
        let advice = advice.expect("a disabled lane carries advice");
        assert!(advice.warning.contains("daemon user"), "{}", advice.warning);
        assert!(
            advice.warning.contains("operator key"),
            "{}",
            advice.warning
        );
        assert!(advice.warning.contains(".ryeos/"), "{}", advice.warning);
        assert!(advice.fix.contains("re-initialize"), "{}", advice.fix);
        assert!(advice.fix.contains("mode: enforce"), "{}", advice.fix);
        let (status, advice) = isolation_mode_advice(true);
        assert_eq!(status, OK);
        assert!(advice.is_none());
    }

    #[test]
    fn capacity_reissue_refuses_while_the_state_lock_is_held_and_names_the_uninitialized_node_next()
    {
        let root = tempfile::tempdir().unwrap();
        let lock_path = ryeos_node_runtime::state_lock::default_lock_path(root.path());
        let held = ryeos_node_runtime::state_lock::StateLock::acquire(&lock_path).unwrap();
        // The operator signs in this process, so the key on the operator's
        // volume is read before the library reaches the lock; the node itself
        // stays uninitialized.
        lillux::crypto::create_signing_key(
            &ryeos_engine::roots::RuntimeRoot::new(root.path().to_path_buf())
                .operator_signing_key_path(),
        )
        .unwrap();
        let console = crate::tty::Console::new(crate::tty::TerminalCapabilities::plain(80));
        let argv: Vec<String> = [
            "--app-root",
            root.path().to_str().unwrap(),
            "--reason",
            "unit",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        // What a running daemon holds is exactly this lock: the command refuses
        // before it opens the account.
        let error = run_node_capacity_reissue_command(&argv, &console).unwrap_err();
        assert!(
            format!("{error:#}").contains("state lock is held"),
            "{error:#}"
        );
        assert!(
            !root
                .path()
                .join(".ryeos/config/onboarding/native-capacity-reissuance.json")
                .exists()
        );
        drop(held);
        // With the lock free, the next refusal is the absent identity of an
        // uninitialized root; nothing about capacity has been touched.
        let error = run_node_capacity_reissue_command(&argv, &console).unwrap_err();
        assert!(
            format!("{error:#}").contains("not initialized"),
            "{error:#}"
        );
        assert!(!root.path().join(".ryeos/config/onboarding").exists());
    }

    #[test]
    fn capacity_repair_account_refuses_while_the_state_lock_is_held_and_writes_nothing() {
        let root = tempfile::tempdir().unwrap();
        let lock_path = ryeos_node_runtime::state_lock::default_lock_path(root.path());
        let held = ryeos_node_runtime::state_lock::StateLock::acquire(&lock_path).unwrap();
        lillux::crypto::create_signing_key(
            &ryeos_engine::roots::RuntimeRoot::new(root.path().to_path_buf())
                .operator_signing_key_path(),
        )
        .unwrap();
        let console = crate::tty::Console::new(crate::tty::TerminalCapabilities::plain(80));
        let argv: Vec<String> = [
            "--app-root",
            root.path().to_str().unwrap(),
            "--reason",
            "unit",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        // A running daemon holds this lock; the command refuses before it
        // opens the account.
        let error = run_node_capacity_repair_account_command(&argv, &console).unwrap_err();
        assert!(
            format!("{error:#}").contains("state lock is held"),
            "{error:#}"
        );
        drop(held);
        let error = run_node_capacity_repair_account_command(&argv, &console).unwrap_err();
        assert!(
            format!("{error:#}").contains("not initialized"),
            "{error:#}"
        );
        assert!(!root.path().join(".ryeos/node/native-capacity").exists());
    }

    #[test]
    fn capacity_repair_banner_reports_the_overwritten_bytes_or_that_nothing_was_written() {
        let report = ryeos_node::native_capacity::RepairReport {
            epoch: 2,
            sequence: 7,
            repaired: true,
            torn_account_digest: Some("a".repeat(64)),
            account_digest: "b".repeat(64),
        };
        let banner = capacity_repair_banner(std::path::Path::new("/srv/node"), &report);
        assert!(banner.heading.starts_with("CAPACITY ACCOUNT REPAIRED"));
        let value = |banner: &crate::tty::StatusBanner, key: &str| {
            banner
                .rows
                .iter()
                .find(|row| row.key.as_deref() == Some(key))
                .map(|row| row.value.clone())
        };
        assert_eq!(value(&banner, "replaced bytes"), Some("a".repeat(64)));
        assert_eq!(value(&banner, "account image"), Some("b".repeat(64)));
        let current = capacity_repair_banner(
            std::path::Path::new("/srv/node"),
            &ryeos_node::native_capacity::RepairReport {
                repaired: false,
                torn_account_digest: None,
                ..report
            },
        );
        assert!(current.heading.starts_with("ACCOUNT ALREADY CURRENT"));
        assert_eq!(value(&current, "replaced bytes"), None);
    }

    #[test]
    fn capacity_reissue_banner_names_the_epochs_and_keeps_allow_restart_separate() {
        let report = ryeos_node::native_capacity::ReissueReport {
            from_epoch: 3,
            to_epoch: 4,
            document_digest: "d".repeat(64),
            settled_incarnation: Some("e".repeat(64)),
            already_applied: false,
            from_account_record: false,
        };
        let banner = capacity_reissue_banner(std::path::Path::new("/srv/node"), &report);
        assert_eq!(banner.heading, "CAPACITY RE-ISSUED: epoch 3 → 4");
        let value = |key: &str| {
            banner
                .rows
                .iter()
                .find(|row| row.key.as_deref() == Some(key))
                .map(|row| row.value.clone())
                .unwrap_or_else(|| panic!("no {key} row"))
        };
        assert_eq!(value("document"), "d".repeat(64));
        assert_eq!(value("settled incarnation"), "e".repeat(64));
        assert!(
            banner
                .rows
                .iter()
                .any(|row| row.key.is_none() && row.value.contains("allow-restart"))
        );
        let applied = capacity_reissue_banner(
            std::path::Path::new("/srv/node"),
            &ryeos_node::native_capacity::ReissueReport {
                already_applied: true,
                settled_incarnation: None,
                ..report
            },
        );
        assert_eq!(applied.heading, "ALREADY RE-ISSUED: epoch 3 → 4");
        assert!(
            applied
                .rows
                .iter()
                .all(|row| row.key.as_deref() != Some("settled incarnation"))
        );
    }

    #[test]
    fn reanchor_banner_reports_the_signed_document_or_that_nothing_moved() {
        let report = ryeos_node::native_capacity::ReanchorReport {
            document_digest: Some("a".repeat(64)),
            prior_binding_digest: Some("b".repeat(64)),
            already_applied: false,
        };
        let banner = capacity_reanchor_banner(std::path::Path::new("/srv/node"), &report);
        assert!(banner.heading.starts_with("CAPACITY RE-ANCHORED"));
        let value = |banner: &crate::tty::StatusBanner, key: &str| {
            banner
                .rows
                .iter()
                .find(|row| row.key.as_deref() == Some(key))
                .map(|row| row.value.clone())
        };
        assert_eq!(value(&banner, "document"), Some("a".repeat(64)));
        assert_eq!(value(&banner, "replaces binding"), Some("b".repeat(64)));
        let unmoved = capacity_reanchor_banner(
            std::path::Path::new("/srv/node"),
            &ryeos_node::native_capacity::ReanchorReport {
                document_digest: None,
                prior_binding_digest: None,
                already_applied: true,
            },
        );
        assert!(unmoved.heading.starts_with("ALREADY ANCHORED"));
        assert_eq!(value(&unmoved, "document"), None);
    }

    fn host_service_for(root: &std::path::Path) -> ryeos_node::supervision::NodeHostService {
        let launch: lillux::HostServiceLaunch = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "executable": "/usr/bin/ryeosd",
            "arguments": ["host-service", "--app-root", root],
            "environment": {},
            "account": {"implementation": "unix", "uid": 1000, "gid": 1000}
        }))
        .unwrap();
        // The association name is the digest host setup derives from the root.
        let name = format!(
            "ryeos-{}",
            lillux::sha256_hex(
                lillux::canonical_json(&serde_json::to_value(root).unwrap())
                    .unwrap()
                    .as_bytes()
            )
        );
        ryeos_node::supervision::NodeHostService::from_association(lillux::HostServiceAssociation {
            name,
            launch: Ok(launch),
            activated: true,
            log_directory: Ok(()),
        })
    }

    #[test]
    fn doctor_names_the_probed_service_manager_or_why_none() {
        use ryeos_core_tools::actions::doctor::{OK, WARN};
        let systemd = host_service_manager_check(Ok(lillux::HostServiceProbe {
            manager: lillux::HostServiceManager::Systemd,
            reason: "systemd is PID 1".to_owned(),
        }));
        assert_eq!(systemd.status, OK);
        assert_eq!(systemd.detail["manager"], "systemd");
        let refused =
            host_service_manager_check(Err(lillux::HostServiceManagerRefusal::Unsupported));
        assert_eq!(refused.status, WARN);
        assert!(
            refused.detail["error"]
                .as_str()
                .unwrap()
                .starts_with("host_service_manager_unsupported")
        );
    }

    #[test]
    fn doctor_host_services_warns_on_a_missing_or_wrong_log_directory() {
        use ryeos_core_tools::actions::doctor::WARN;
        let directory = tempfile::tempdir().unwrap();
        let mut service = host_service_for(directory.path());
        service.log_problem = Some(
            "host_service_log_directory_refused: /var/log/lillux-host-service/ryeos-x: owner 0:0 mode 0755; ..."
                .into(),
        );
        let row = host_services_check(Ok(Some(vec![service])));
        assert_eq!(row.status, WARN);
        assert_eq!(row.detail["log_directories"].as_array().unwrap().len(), 1);
        assert!(
            row.detail["log_directories"][0]["log_directory"]
                .as_str()
                .unwrap()
                .contains("host_service_log_directory_refused")
        );
    }

    #[test]
    fn doctor_host_services_warns_on_orphan() {
        use ryeos_core_tools::actions::doctor::{NA, OK, WARN};
        let directory = tempfile::tempdir().unwrap();
        let live = directory.path().join("live");
        std::fs::create_dir(&live).unwrap();
        let gone = directory.path().join("gone");

        let healthy = host_services_check(Ok(Some(vec![host_service_for(&live)])));
        assert_eq!(healthy.status, OK);
        assert_eq!(healthy.detail["services"], 1);

        let orphaned = host_services_check(Ok(Some(vec![
            host_service_for(&live),
            host_service_for(&gone),
        ])));
        assert_eq!(orphaned.name, "host_services");
        assert_eq!(orphaned.status, WARN);
        let listed = orphaned.detail["orphaned"].as_array().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["app_root"], serde_json::json!(gone));
        assert!(
            orphaned.detail["fix"]
                .as_str()
                .unwrap()
                .contains("ryeos node host retire --orphaned --confirm")
        );

        assert_eq!(host_services_check(Ok(None)).status, NA);
        assert_eq!(
            host_services_check(Err(anyhow::anyhow!("unsafe ownership"))).status,
            WARN
        );
    }

    const PUBLISHER_FLAGS: [&str; 10] = [
        "--publisher-key",
        "/srv/publisher/key.pem",
        "--publisher-bearer-file",
        "/srv/publisher/bearer",
        "--publisher-policy",
        "/srv/publisher/policy.json",
        "--publisher-bundle-release-root",
        "/srv/publisher/bundle-release",
        "--publisher-bind",
        "127.0.0.1:7411",
    ];

    #[test]
    fn setup_steps_end_with_the_exact_next_command() {
        use std::path::Path;
        assert_eq!(next_after_host_setup(None), "next: ryeos start");
        assert_eq!(
            next_after_host_setup(Some(Path::new("/srv/node"))),
            "next: ryeos start --app-root /srv/node"
        );
        assert_eq!(
            next_after_start(None),
            "next: ryeos tui  (open the workspace)"
        );
        assert_eq!(
            next_after_start(Some(Path::new("/srv/my node's"))),
            r"next: RYEOS_APP_ROOT='/srv/my node'\''s' ryeos tui  (open the workspace)"
        );
    }

    #[test]
    fn a_host_below_the_floor_is_refused_on_one_line_with_the_fix_in_both_places() {
        let facts = lillux::host_floor::HostFloorFacts {
            peer_pidfd: Ok(()),
            group_signal: Err("EINVAL".to_owned()),
            glibc: lillux::host_floor::GlibcVersion::parse("2.36"),
        };
        let refused = lillux::host_floor::judge(&facts).expect_err("below the kernel floor");
        let line = host_floor_refusal_line(&refused);
        assert!(!line.contains('\n'), "{line}");
        assert!(line.starts_with("kernel_feature_missing: "), "{line}");
        assert!(line.contains("; fix: boot Linux 6.9 or newer"), "{line}");
        assert!(line.contains("linux-generic-hwe-24.04"), "{line}");
        let row = host_floor_check(&facts);
        assert_eq!(row.detail["fix"], refused.fix());
        assert_eq!(
            row.detail["kernel"],
            serde_json::json!(lillux::host_floor::kernel_release())
        );
    }

    fn host_setup_args(extra: &[&str]) -> std::result::Result<NodeHostSetupArgs, clap::Error> {
        NodeHostSetupArgs::try_parse_from(
            [
                "--confirm",
                "--node-memory-bytes",
                "268435456",
                "--node-processes",
                "64",
                "--controller-reserve-bytes",
                "67108864",
                "--controller-oom-score-adj",
                "-500",
            ]
            .into_iter()
            .chain(extra.iter().copied()),
        )
    }

    #[test]
    fn host_setup_publisher_flags_come_all_together_or_not_at_all() {
        let none = host_setup_args(&[]).unwrap();
        assert!(declared_bundle_publisher(&none).unwrap().is_none());

        let all = host_setup_args(&PUBLISHER_FLAGS).unwrap();
        let declaration = declared_bundle_publisher(&all).unwrap().unwrap();
        assert_eq!(
            declaration.key_file,
            PathBuf::from("/srv/publisher/key.pem")
        );
        assert_eq!(declaration.bind.to_string(), "127.0.0.1:7411");

        // Dropping any one flag (with its value) is refused.
        for index in (0..PUBLISHER_FLAGS.len()).step_by(2) {
            let mut partial = PUBLISHER_FLAGS.to_vec();
            partial.drain(index..index + 2);
            assert!(
                host_setup_args(&partial).is_err(),
                "{} alone must be refused",
                PUBLISHER_FLAGS[index]
            );
        }
        assert!(host_setup_args(&PUBLISHER_FLAGS[..2]).is_err());

        // The publisher's program is never a flag: it is always the one beside
        // this installation's binaries.
        let mut named = PUBLISHER_FLAGS.to_vec();
        named.extend(["--publisher-executable", "/usr/bin/env"]);
        assert!(host_setup_args(&named).is_err());
    }

    #[test]
    fn host_setup_passes_the_declared_publisher_last_as_canonical_json() {
        let all = host_setup_args(&PUBLISHER_FLAGS).unwrap();
        let declaration = declared_bundle_publisher(&all).unwrap().unwrap();
        let account: lillux::ControllerAccount = serde_json::from_value(
            serde_json::json!({"implementation": "unix", "uid": 1000, "gid": 1000}),
        )
        .unwrap();
        let resources = lillux::NodeHostResources {
            maximum_memory_bytes: 268435456,
            maximum_processes: 64,
            controller_reserve_bytes: 67108864,
            controller_oom_score_adj: -500,
        };
        let plain =
            host_provision_arguments(Path::new("/node"), &account, &resources, None).unwrap();
        assert_eq!(plain.len(), 7);
        assert_eq!(plain[5], "--node-resources-json");

        let declared =
            host_provision_arguments(Path::new("/node"), &account, &resources, Some(&declaration))
                .unwrap();
        assert_eq!(declared.len(), 9);
        assert_eq!(declared[..7], plain[..]);
        assert_eq!(declared[7], "--bundle-publisher-json");
        let json = declared[8].to_str().unwrap();
        assert!(!json.contains(' '), "{json}");
        assert_eq!(
            json,
            "{\"bearer_file\":\"/srv/publisher/bearer\",\"bind\":\"127.0.0.1:7411\",\
             \"bundle_release_root\":\"/srv/publisher/bundle-release\",\
             \"key_file\":\"/srv/publisher/key.pem\",\
             \"policy_file\":\"/srv/publisher/policy.json\"}"
        );
    }

    #[test]
    fn host_setup_refuses_publisher_paths_inside_a_registered_project() {
        let all = host_setup_args(&PUBLISHER_FLAGS).unwrap();
        let declaration = declared_bundle_publisher(&all).unwrap().unwrap();
        require_publisher_paths_outside_projects(&declaration, &[PathBuf::from("/home/project")])
            .unwrap();
        let error = require_publisher_paths_outside_projects(
            &declaration,
            &[
                PathBuf::from("/home/project"),
                PathBuf::from("/srv/publisher"),
            ],
        )
        .unwrap_err();
        assert!(error.to_string().contains("/srv/publisher"), "{error}");
        // A sibling whose name merely shares a prefix is outside.
        require_publisher_paths_outside_projects(&declaration, &[PathBuf::from("/srv/pub")])
            .unwrap();
    }

    #[test]
    fn host_retire_requires_confirm() {
        let unconfirmed = NodeHostRetireArgs::try_parse_from(["--orphaned"]).unwrap();
        let error = host_retire_arguments(&unconfirmed).unwrap_err();
        assert!(error.to_string().contains("--confirm"));

        let sweep = NodeHostRetireArgs::try_parse_from(["--orphaned", "--confirm"]).unwrap();
        assert_eq!(
            host_retire_arguments(&sweep).unwrap(),
            ["host-retire", "--orphaned"]
        );

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("node");
        let by_root = NodeHostRetireArgs::try_parse_from([
            std::ffi::OsStr::new("--app-root"),
            root.as_os_str(),
            std::ffi::OsStr::new("--confirm"),
        ])
        .unwrap();
        assert_eq!(
            host_retire_arguments(&by_root).unwrap(),
            [
                std::ffi::OsString::from("host-retire"),
                "--app-root".into(),
                root.clone().into_os_string(),
            ]
        );

        assert!(
            NodeHostRetireArgs::try_parse_from([
                std::ffi::OsStr::new("--orphaned"),
                std::ffi::OsStr::new("--app-root"),
                root.as_os_str(),
                std::ffi::OsStr::new("--confirm"),
            ])
            .is_err()
        );
    }

    #[test]
    fn doctor_has_no_remote_content_testimony_row_finding_on_an_empty_root() {
        let directory = tempfile::tempdir().unwrap();
        let check = remote_content_testimonies_check(directory.path());
        assert_eq!(check.name, "remote_content_testimonies");
        assert_eq!(check.status, ryeos_core_tools::actions::doctor::NA);
    }

    #[test]
    fn doctor_service_window_row_is_na_when_stopped() {
        use ryeos_core_tools::actions::doctor::{NA, OK};
        let stopped = service_window_check(false, None);
        assert_eq!(stopped.name, "service_window");
        assert_eq!(stopped.status, NA);
        assert_eq!(stopped.detail["fix"], "ryeos start");
        let unreported = service_window_check(true, None);
        assert_eq!(unreported.status, NA);
        let window = ryeos_node::ServiceWindow {
            seconds_until_rollover: 4_380,
            work_steps_until_rollover: 61_000_000,
            rolls_at: "2026-07-14T01:13:00Z".into(),
        };
        let running = service_window_check(true, Some(&window));
        assert_eq!(running.status, OK);
        assert_eq!(running.detail["seconds_until_rollover"], 4_380);
        assert_eq!(running.detail["work_steps_until_rollover"], 61_000_000);
        assert_eq!(running.detail["rolls_at"], "2026-07-14T01:13:00Z");
    }

    #[test]
    fn doctor_reports_whether_the_app_root_identity_survives_a_reattach() {
        let directory = tempfile::tempdir().unwrap();
        let check = durable_identity_check(directory.path());
        assert_eq!(check.name, "durable_identity");
        assert!(
            check.status == ryeos_core_tools::actions::doctor::OK
                || check.status == ryeos_core_tools::actions::doctor::WARN,
            "{}",
            check.detail
        );
        let stability = check.detail["app_root"].as_str().unwrap();
        assert!(
            ["reattach_stable", "attachment_bound"].contains(&stability),
            "{stability}"
        );
        let missing = durable_identity_check(&directory.path().join("absent"));
        assert_eq!(missing.status, ryeos_core_tools::actions::doctor::FAIL);
    }

    #[test]
    fn doctor_lists_each_kept_detached_reservation_with_its_refusal_code() {
        use ryeos_core_tools::actions::doctor::{OK, WARN};
        let app_root = tempfile::tempdir().unwrap();
        let state_dir =
            ryeos_engine::roots::RuntimeRoot::new(app_root.path().to_path_buf()).state();
        std::fs::create_dir_all(&state_dir).unwrap();
        let clean = detached_birth_refusal_check(app_root.path());
        assert_eq!(clean.name, "detached_birth_refusals");
        assert_eq!(clean.status, OK);

        ryeos_app::detached_birth_refusal_report::write_report(
            &state_dir,
            vec![
                ryeos_app::detached_birth_refusal_report::DetachedBirthRefusal {
                    operation_id: "op-refused".to_owned(),
                    child_thread_id: "T-unborn".to_owned(),
                    parent_thread_id: "T-parent".to_owned(),
                    code: "resume_project_not_admitted".to_owned(),
                },
            ],
        )
        .unwrap();
        let refused = detached_birth_refusal_check(app_root.path());
        assert_eq!(refused.status, WARN);
        let listed = &refused.detail["reservations"][0];
        assert_eq!(listed["operation_id"], "op-refused");
        assert_eq!(listed["child_thread_id"], "T-unborn");
        assert_eq!(listed["code"], "resume_project_not_admitted");
    }

    #[test]
    fn doctor_names_the_cure_for_a_newly_required_policy_section() {
        use ryeos_node_runtime::node_policy::generation::{
            NodePolicySectionsMissing, POLICY_GENERATION_RESET_COMMAND,
        };
        let error = anyhow::Error::new(NodePolicySectionsMissing {
            directory: PathBuf::from("/node/.ryeos/node/policies"),
            sections: vec!["event_storage".to_owned()],
        })
        .context("load verified node policy generation");
        let detail = node_policy_failure_detail(std::path::Path::new("/nonexistent"), error);
        assert_eq!(detail["code"], "node_policy_section_missing");
        assert_eq!(detail["sections"], serde_json::json!(["event_storage"]));
        assert!(
            detail["fix"]
                .as_str()
                .unwrap()
                .contains(POLICY_GENERATION_RESET_COMMAND)
        );

        let other = node_policy_failure_detail(
            std::path::Path::new("/nonexistent"),
            anyhow::anyhow!("signature mismatch"),
        );
        assert!(other.get("code").is_none());
        assert!(
            other["error"]
                .as_str()
                .unwrap()
                .contains("signature mismatch")
        );
    }

    /// Init options for a standard/local node from this repo's bundles.
    fn doctor_init_options(app_root: &std::path::Path, replace: bool) -> ryeos_node::InitOptions {
        let root = ryeos_engine::test_support::workspace_root();
        ryeos_node::InitOptions {
            app_root: app_root.to_path_buf(),
            bind: None,
            uds_path: None,
            source_dir: root.join("bundles"),
            trust_files: vec![root.join(".dev-keys/PUBLISHER_DEV_TRUST.toml")],
            node_profile: Some("standard".to_owned()),
            host_class: Some("local".to_owned()),
            substrate_identity: (!replace).then(|| {
                ryeos_node::SubstrateIdentity::new(
                    format!("sha256:{}", "1".repeat(64)),
                    1,
                    Some("standard".to_owned()),
                    Some("local".to_owned()),
                )
                .unwrap()
            }),
            replace_node_policy_generation: replace,
            policy_carry: ryeos_node_runtime::node_policy::generation::PolicyCarryChoices {
                keep: Default::default(),
                reset: replace
                    .then(|| "ui_browser_sessions".to_owned())
                    .into_iter()
                    .collect(),
            },
            replace_substrate_identity: false,
            confirm_substrate_identity_replacement: false,
            invalidate_bindings: Vec::new(),
            skip_preflight: true,
        }
    }

    #[test]
    fn doctor_fails_a_schema_five_browser_session_policy_with_the_command_until_reset() {
        use ryeos_core_tools::actions::doctor::{FAIL, OK};
        let directory = tempfile::tempdir().unwrap();
        let app_root = directory.path().join("state");
        ryeos_node::run_init(&doctor_init_options(&app_root, false)).expect("initialize the node");
        assert_eq!(node_policy_check(&app_root).status, OK);
        assert_eq!(ui_browser_sessions_check(&app_root, true).status, OK);

        // The section as a node signed it at schema 5, before `max_art_grants`.
        let trust = ryeos_engine::trust::TrustStore::load_node_registry(&app_root).unwrap();
        let current = ryeos_node_runtime::node_policy::generation::load_policy_generation(
            &app_root,
            &trust,
            &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        )
        .unwrap();
        let mut body = current.policies()["ui_browser_sessions"].clone();
        body["schema"] = serde_json::json!(5);
        body.as_object_mut().unwrap().remove("max_art_grants");
        let identity = ryeos_node_runtime::identity::NodeIdentity::load(
            &app_root.join(".ryeos/node/identity/private_key.pem"),
        )
        .unwrap();
        let path = app_root.join(".ryeos/node/policies/ui_browser_sessions.yaml");
        std::fs::remove_file(&path).unwrap();
        std::fs::write(
            &path,
            ryeos_node_runtime::node_document::render_signed_item(
                "ui_browser_sessions",
                "policy",
                &body,
                &identity,
            )
            .unwrap(),
        )
        .unwrap();

        for row in [
            node_policy_check(&app_root),
            ui_browser_sessions_check(&app_root, true),
        ] {
            assert_eq!(row.status, FAIL, "{}: {}", row.name, row.detail);
            assert_eq!(row.detail["code"], "node_policy_section_schema_stale");
            assert_eq!(row.detail["section"], "ui_browser_sessions");
            assert_eq!(row.detail["stored_schema"], 5);
            assert_eq!(row.detail["required_schema"], 7);
            let command = row.detail["command"].as_str().unwrap();
            assert!(
                command.starts_with(
                    "ryeos node reset policy-generation --node-profile standard \
                     --host-class local"
                ) && command.ends_with("--confirm"),
                "{command}"
            );
            assert!(row.detail["fix"].as_str().unwrap().contains(command));
        }

        // The named replacement cures it.
        ryeos_node::run_init(&doctor_init_options(&app_root, true))
            .expect("replace the generation");
        assert_eq!(node_policy_check(&app_root).status, OK);
        assert_eq!(ui_browser_sessions_check(&app_root, true).status, OK);
    }

    /// A node whose operator applied their own `ui_browser_sessions` through
    /// the signed `policy-apply`, and a shipped source holding the standard
    /// profile (signed by the development key, which the node trusts) that
    /// the tests can change.
    struct OperatorAppliedNode {
        /// Keeps the node's directory alive.
        _directory: tempfile::TempDir,
        app_root: PathBuf,
        shipped: PathBuf,
        profile: String,
        console: crate::tty::Console,
    }

    impl OperatorAppliedNode {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let app_root = directory.path().join("state");
            ryeos_node::run_init(&doctor_init_options(&app_root, false))
                .expect("initialize the node");
            let console = crate::tty::Console::new(crate::tty::TerminalCapabilities::plain(80));
            let trust = ryeos_engine::trust::TrustStore::load_node_registry(&app_root).unwrap();
            let current = ryeos_node_runtime::node_policy::generation::load_policy_generation(
                &app_root,
                &trust,
                &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
            )
            .unwrap();
            let mut body = current.policies()["ui_browser_sessions"].clone();
            body["max_art_grants"] = serde_json::json!(300);
            let source_file = directory.path().join("ui_browser_sessions.yaml");
            std::fs::write(&source_file, serde_json::to_string(&body).unwrap()).unwrap();
            run_node_policy_apply_command(
                &[
                    "ui_browser_sessions".to_owned(),
                    source_file.display().to_string(),
                    "--app-root".to_owned(),
                    app_root.display().to_string(),
                ],
                &console,
            )
            .expect("the operator applies their own section");

            let workspace = ryeos_engine::test_support::workspace_root();
            let profile = std::fs::read_to_string(
                workspace.join("bundles/.ryeos/node/init/profiles/standard.yaml"),
            )
            .unwrap();
            let node = Self {
                shipped: directory.path().join("shipped"),
                _directory: directory,
                app_root,
                profile,
                console,
            };
            node.ship(&node.profile.clone());
            node
        }

        /// Install `text` as the shipped standard profile, signed by the
        /// development key.
        fn ship(&self, text: &str) {
            let workspace = ryeos_engine::test_support::workspace_root();
            let key =
                lillux::crypto::load_signing_key(&workspace.join(".dev-keys/PUBLISHER_DEV.pem"))
                    .unwrap();
            let profiles = self.shipped.join(".ryeos/node/init/profiles");
            std::fs::create_dir_all(&profiles).unwrap();
            let body = lillux::signature::strip_signature_lines(text);
            std::fs::write(
                profiles.join("standard.yaml"),
                lillux::signature::sign_content(&body, &key, "#", None),
            )
            .unwrap();
        }

        fn row(&self) -> ryeos_core_tools::actions::doctor::CheckResult {
            unreapplied_sections_check_from(&self.app_root, Some(self.shipped.clone()))
        }

        fn accept(&self, section: &str) -> Result<()> {
            run_node_policy_apply_command(
                &[
                    "--accept-shipped".to_owned(),
                    section.to_owned(),
                    "--source".to_owned(),
                    self.shipped.display().to_string(),
                    "--app-root".to_owned(),
                    self.app_root.display().to_string(),
                ],
                &self.console,
            )
        }

        /// What `ryeos node reset policy-generation --reset-section` does to
        /// the generation: record the reset sections, then replace it.
        fn reset(&self, keep: &[&str], reset: &[&str]) {
            let names = |list: &[&str]| {
                list.iter()
                    .map(|name| (*name).to_owned())
                    .collect::<Vec<_>>()
            };
            let entries = crate::node_upgrade::not_reapplied_for_reset(
                &self.app_root,
                &self.shipped,
                "standard",
                "local",
                &names(keep),
                &names(reset),
            )
            .unwrap();
            crate::node_upgrade::write_not_reapplied(&self.app_root, entries).unwrap();
            let mut options = doctor_init_options(&self.app_root, true);
            options.policy_carry =
                ryeos_node_runtime::node_policy::generation::PolicyCarryChoices {
                    keep: keep.iter().map(|name| (*name).to_owned()).collect(),
                    reset: reset.iter().map(|name| (*name).to_owned()).collect(),
                };
            ryeos_node::run_init(&options).expect("replace the generation");
        }
    }

    #[test]
    fn a_reset_operator_section_is_listed_until_accepted_and_again_when_the_shipped_value_changes()
    {
        use ryeos_core_tools::actions::doctor::{NA, OK, WARN};
        let node = OperatorAppliedNode::new();
        assert_eq!(node.row().status, NA, "no upgrade has reset anything yet");

        node.reset(&[], &["ui_browser_sessions"]);
        let row = node.row();
        assert_eq!(row.status, WARN, "{}", row.detail);
        assert_eq!(row.detail["sections"][0]["section"], "ui_browser_sessions");

        // A section the record does not hold is refused with its code.
        let error = node.accept("launch_trust").unwrap_err();
        let refusal =
            ryeos_node::unreapplied_sections::SectionNotPendingAcceptance::find(&error).unwrap();
        assert_eq!(refusal.code, "policy_section_not_pending_acceptance");
        assert_eq!(node.row().status, WARN);

        // The signed accept-shipped operation clears the row.
        node.accept("ui_browser_sessions")
            .expect("accept the shipped value");
        let row = node.row();
        assert_eq!(row.status, OK, "{}", row.detail);

        // A different shipped value is pending again.
        let changed = node
            .profile
            .replace("    max_art_grants: 256", "    max_art_grants: 257");
        assert_ne!(changed, node.profile);
        node.ship(&changed);
        let row = node.row();
        assert_eq!(row.status, WARN, "{}", row.detail);
        assert_eq!(row.detail["sections"][0]["section"], "ui_browser_sessions");
    }

    #[test]
    fn a_permitted_image_seed_reset_applies_and_records_its_section() {
        use ryeos_core_tools::actions::doctor::{NA, WARN};
        let node = OperatorAppliedNode::new();
        assert_eq!(node.row().status, NA);
        let workspace = ryeos_engine::test_support::workspace_root();
        // The real command: the node's own operator key signs it, the node
        // judges it ready, the record is written under the lock the
        // application holds, and the reset applies.
        run_node_policy_generation_reset_command(
            &[
                "--source".to_owned(),
                workspace.join("bundles").display().to_string(),
                "--node-profile".to_owned(),
                "standard".to_owned(),
                "--host-class".to_owned(),
                "local".to_owned(),
                "--app-root".to_owned(),
                node.app_root.display().to_string(),
                "--reset-section".to_owned(),
                "ui_browser_sessions".to_owned(),
                "--confirm".to_owned(),
            ],
            &node.console,
        )
        .expect("a reset the node permits applies");
        let row = node.row();
        assert_eq!(row.status, WARN, "{}", row.detail);
        assert_eq!(row.detail["sections"][0]["section"], "ui_browser_sessions");
    }

    #[test]
    fn a_reset_the_node_refuses_changes_no_node_file() {
        use ryeos_core_tools::actions::doctor::NA;
        let node = OperatorAppliedNode::new();
        let node_key = ryeos_node::unreapplied_sections::load_node_signing_key(&node.app_root)
            .expect("the node key");
        let entries_in_log = |app_root: &Path| {
            ryeos_node_runtime::authority_log::AuthorityLog::open_read(
                app_root,
                &node_key.public_key(),
            )
            .expect("open the authority log")
            .entries()
            .len()
        };
        let before = entries_in_log(&node.app_root);

        // A key the node holds no grant for is refused with its typed code
        // before anything is signed, and nothing is written to the node's
        // ledger.
        let entries = || {
            crate::node_upgrade::not_reapplied_for_reset(
                &node.app_root,
                &node.shipped,
                "standard",
                "local",
                &[],
                &["ui_browser_sessions".to_owned()],
            )
            .unwrap()
        };
        let stranger_dir = tempfile::tempdir().unwrap();
        let stranger_path = stranger_dir.path().join("stranger.pem");
        lillux::crypto::create_signing_key(&stranger_path).unwrap();
        let stranger = lillux::crypto::load_signing_key(&stranger_path).unwrap();
        let seed_digest = ryeos_node::offline_operation::seed::seed_tree_digest(&node.shipped)
            .expect("measure the image seed");
        let arguments = serde_json::to_value(
            ryeos_node::offline_operation::handlers::PolicyReplaceArguments {
                seed_digest,
                node_profile: "standard".to_owned(),
                host_class: "local".to_owned(),
                substrate_image_digest: "sha256:image".to_owned(),
                trust_documents: Default::default(),
                policy_carry: Default::default(),
                invalidate_bindings: Vec::new(),
            },
        )
        .unwrap();
        let host = crate::offline_apply::CliHost::new()
            .with_image_seed(node.shipped.clone(), "sha256:image".to_owned());
        let error = apply_image_seed_reset(
            &node.app_root,
            &host,
            &stranger,
            arguments,
            "unused".to_owned(),
            entries(),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("offline_operation_signer_ungranted"),
            "{error:#}"
        );
        assert_eq!(entries_in_log(&node.app_root), before);

        assert_eq!(node.row().status, NA, "a refused reset recorded sections");
    }

    #[test]
    fn a_policy_generation_reset_records_only_the_operator_sections_it_resets() {
        use ryeos_core_tools::actions::doctor::NA;
        let node = OperatorAppliedNode::new();
        // Kept, or not named, the operator's section carries forward and
        // nothing is recorded.
        node.reset(&["ui_browser_sessions"], &[]);
        assert_eq!(node.row().status, NA);
        assert!(
            ryeos_node::unreapplied_sections::load_not_reapplied(&node.app_root)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_policy_generation_reset_of_an_operator_section_records_both_digests() {
        use ryeos_node::unreapplied_sections::{load_not_reapplied, section_value_digest};
        let node = OperatorAppliedNode::new();
        let trust = ryeos_engine::trust::TrustStore::load_node_registry(&node.app_root).unwrap();
        let operator_value =
            ryeos_node_runtime::node_policy::generation::read_installed_policy_bodies(
                &node.app_root,
                &trust,
            )
            .unwrap()
            .unwrap()
            .policies["ui_browser_sessions"]
                .clone();
        node.reset(&[], &["ui_browser_sessions"]);
        let record = load_not_reapplied(&node.app_root).unwrap().unwrap();
        assert_eq!(record.sections.len(), 1);
        let entry = &record.sections[0];
        assert_eq!(entry.section, "ui_browser_sessions");
        assert_eq!(
            entry.operator_digest,
            section_value_digest(&operator_value).unwrap()
        );
        let shipped_now =
            crate::node_upgrade::current_section_bodies(&node.app_root, Some(node.shipped.clone()))
                .unwrap()
                .shipped;
        assert_eq!(
            entry.shipped_digest,
            Some(section_value_digest(&shipped_now["ui_browser_sessions"]).unwrap())
        );
    }

    #[test]
    fn doctor_lists_vault_names_that_have_no_ceiling() {
        use ryeos_core_tools::actions::doctor::{NA, OK, WARN};
        use ryeos_node_runtime::node_policy::sections::recipients::NameRecipients;
        use ryeos_node_runtime::node_policy::sections::sealed_vault_names::{
            SEALED_VAULT_NAMES_POLICY_SCHEMA, SealedVaultName, SealedVaultNamesPolicy,
        };
        let listed = |principal: &str| NameRecipients {
            principals: vec![principal.to_owned()],
            capabilities: Vec::new(),
        };
        let policy = SealedVaultNamesPolicy {
            schema: SEALED_VAULT_NAMES_POLICY_SCHEMA,
            names: vec![SealedVaultName {
                name: "API_KEY".to_owned(),
                recipients: listed("fp:b"),
                writers: listed("fp:op"),
            }],
        };
        let stored = vec!["API_KEY".to_owned(), "OLD_KEY".to_owned()];
        let row = vault_ceiling_row(Ok(stored), &policy);
        assert_eq!(row.name, "vault_names_without_ceiling");
        assert_eq!(row.status, WARN);
        assert_eq!(row.detail["names"], serde_json::json!(["OLD_KEY"]));
        assert!(
            row.detail["fix"]
                .as_str()
                .unwrap()
                .contains("policy-apply sealed_vault_names")
        );
        let all_listed = vault_ceiling_row(Ok(vec!["API_KEY".to_owned()]), &policy);
        assert_eq!(all_listed.status, OK);
        let empty = vault_ceiling_row(Ok(Vec::new()), &policy);
        assert_eq!(empty.status, OK);
        let unreadable = vault_ceiling_row(Err(anyhow::anyhow!("pending rewrap")), &policy);
        assert_eq!(unreadable.status, WARN);
        let directory = tempfile::tempdir().unwrap();
        assert_eq!(
            vault_names_without_ceiling_check(directory.path(), false).status,
            NA
        );
    }

    #[test]
    fn doctor_reports_browser_session_policy_as_not_applicable_before_init() {
        let directory = tempfile::tempdir().unwrap();
        let row = ui_browser_sessions_check(directory.path(), false);
        assert_eq!(row.name, "ui_browser_sessions");
        assert_eq!(row.status, ryeos_core_tools::actions::doctor::NA);
    }

    #[test]
    fn doctor_renders_composition_storage_and_exposure_rows() {
        use lillux::process_control::{
            CapabilityEvidence, HostFacts, ProofSource, STORAGE_DURABLE_ROOT,
        };
        use ryeos_node::capability_report::{
            FloorAdmission, NodeCapabilityReport, NodeComposition, NodeExposure, ReportGeneration,
            SignedNodeCapabilityReport,
        };
        let mut missing = std::collections::BTreeMap::new();
        missing.insert(
            STORAGE_DURABLE_ROOT.to_owned(),
            "the app root /data/app is on overlay (the container's writable layer)".to_owned(),
        );
        missing.insert(
            lillux::process_control::PERSISTENCE_DURABLE_STATE.to_owned(),
            "no persistent disk; 24 h hard lifetime (fixture)".to_owned(),
        );
        let report = NodeCapabilityReport {
            schema: ryeos_node::capability_report::CAPABILITY_REPORT_SCHEMA.to_owned(),
            node_fingerprint: "fixture".to_owned(),
            daemon_digest: "sha256:abc".to_owned(),
            generated_at: "fixture".to_owned(),
            generation: ReportGeneration {
                boot_id: "fixture".to_owned(),
                cgroup_enclosure: None,
            },
            subject: "node".to_owned(),
            composition: NodeComposition {
                profile: Some("hosted-node".to_owned()),
                host_class: "hosted".to_owned(),
                bundles: vec!["core".to_owned()],
                compiled_features: vec!["model-provider-setup".to_owned(), "scheduling".to_owned()],
                policy_generation: "fixture".to_owned(),
            },
            exposure: NodeExposure::unattested(vec!["[::]:8080".to_owned()]),
            host: HostFacts::observe(0, std::path::Path::new("/")),
            credential_home: lillux::process_control::PrivateDirectoryFacts::observe(
                std::path::Path::new("/"),
                std::path::Path::new("/"),
            ),
            durable_identity: ryeos_node::capability_report::DurableIdentityFacts {
                app_root: lillux::IdentityStability::ReattachStable,
                resume_root_identity:
                    ryeos_node::capability_report::ResumeRootIdentityGuarantee::SameBoot,
            },
            in_place_roots: std::collections::BTreeMap::new(),
            provided: std::collections::BTreeMap::new(),
            missing,
            capacity: std::collections::BTreeMap::new(),
            floor: FloorAdmission {
                requires: Vec::new(),
                admitted: true,
                met_by: std::collections::BTreeMap::new(),
                unmet: std::collections::BTreeMap::new(),
            },
            established_residency: None,
            publications: ryeos_node::capability_report::PublicationsReport::empty(1 << 30),
            secret_floor: ryeos_node::capability_report::SecretFloorReport::current(),
        };
        let row = |section: &crate::tty::Section, key: &str| {
            section
                .rows
                .iter()
                .find(|row| row.key.as_deref() == Some(key))
                .map(|row| row.value.clone())
                .unwrap_or_else(|| panic!("no {key} row in {section:?}"))
        };
        let signed = SignedNodeCapabilityReport {
            report: report.clone(),
            digest: "sha256:fixture".to_owned(),
            signer: "fp:fixture".to_owned(),
            signature: String::new(),
        };
        let section = capability_section(Some(&signed), None);
        assert_eq!(row(&section, "host class"), "hosted");
        assert_eq!(
            row(&section, "compiled features"),
            "model-provider-setup, scheduling"
        );
        assert_eq!(row(&section, "daemon binary"), "sha256:abc");
        assert!(
            row(&section, "app root storage")
                .starts_with("not durable: the app root /data/app is on overlay")
        );
        assert_eq!(
            row(&section, "durable state"),
            "persistence:durable_state missing: no persistent disk; 24 h hard lifetime (fixture)"
        );
        assert_eq!(
            row(&section, "credential home"),
            "credential:private_home not decided"
        );
        assert_eq!(row(&section, "listeners"), "[::]:8080");
        assert_eq!(
            row(&section, "ingress"),
            "unattested: no provider attests what fronts this listener"
        );
        let json = app_root_storage_json(&report);
        assert!(
            json["decision"]["missing"]
                .as_str()
                .unwrap()
                .contains("overlay"),
            "{json}"
        );

        let mut durable = report;
        durable.missing.clear();
        durable.provided.insert(
            STORAGE_DURABLE_ROOT.to_owned(),
            CapabilityEvidence {
                source: ProofSource::Measured,
                provider: lillux::process_control::HOST_PROVIDER.to_owned(),
                basis: "ext4 at /data, durable by mount".to_owned(),
            },
        );
        durable.exposure.listeners.clear();
        let signed = SignedNodeCapabilityReport {
            report: durable,
            digest: signed.digest,
            signer: signed.signer,
            signature: signed.signature,
        };
        let section = capability_section(Some(&signed), None);
        assert_eq!(
            row(&section, "app root storage"),
            "durable (measured): ext4 at /data, durable by mount"
        );
        assert_eq!(row(&section, "listeners"), "none");
    }

    /// The doctor shows what the daemon proved about its dumpable flag: the
    /// proof line when it cleared it, and the refusal with the reason (and
    /// cure) the report carries when it did not.
    #[test]
    fn doctor_shows_the_daemon_dumpable_guarantee_and_the_refusal_reason() {
        use lillux::process_control::{CapabilityEvidence, HostFacts, ProofSource};
        use ryeos_node::capability_report::{
            FloorAdmission, NodeCapabilityReport, NodeComposition, NodeExposure,
            PROCESS_DAEMON_DUMPABLE, ReportGeneration, SignedNodeCapabilityReport,
        };
        let report_with =
            |provided: std::collections::BTreeMap<String, CapabilityEvidence>,
             missing: std::collections::BTreeMap<String, String>| {
                SignedNodeCapabilityReport {
                    report: NodeCapabilityReport {
                        schema: ryeos_node::capability_report::CAPABILITY_REPORT_SCHEMA.to_owned(),
                        node_fingerprint: "fixture".to_owned(),
                        daemon_digest: "sha256:abc".to_owned(),
                        generated_at: "fixture".to_owned(),
                        generation: ReportGeneration {
                            boot_id: "fixture".to_owned(),
                            cgroup_enclosure: None,
                        },
                        subject: "node".to_owned(),
                        composition: NodeComposition {
                            profile: None,
                            host_class: "local".to_owned(),
                            bundles: vec!["core".to_owned()],
                            compiled_features: Vec::new(),
                            policy_generation: "fixture".to_owned(),
                        },
                        exposure: NodeExposure::unattested(Vec::new()),
                        host: HostFacts::observe(0, std::path::Path::new("/")),
                        credential_home: lillux::process_control::PrivateDirectoryFacts::observe(
                            std::path::Path::new("/"),
                            std::path::Path::new("/"),
                        ),
                        durable_identity: ryeos_node::capability_report::DurableIdentityFacts {
                            app_root: lillux::IdentityStability::ReattachStable,
                            resume_root_identity:
                                ryeos_node::capability_report::ResumeRootIdentityGuarantee::SameBoot,
                        },
                        in_place_roots: std::collections::BTreeMap::new(),
                        provided,
                        missing,
                        capacity: std::collections::BTreeMap::new(),
                        floor: FloorAdmission {
                            requires: Vec::new(),
                            admitted: true,
                            met_by: std::collections::BTreeMap::new(),
                            unmet: std::collections::BTreeMap::new(),
                        },
                        established_residency: None,
                        publications: ryeos_node::capability_report::PublicationsReport::empty(
                            1 << 30,
                        ),
                        secret_floor: ryeos_node::capability_report::SecretFloorReport::current(),
                    },
                    digest: "sha256:fixture".to_owned(),
                    signer: "fp:fixture".to_owned(),
                    signature: String::new(),
                }
            };
        let texts = |signed: &SignedNodeCapabilityReport| -> Vec<String> {
            capability_section(Some(signed), None)
                .rows
                .iter()
                .map(|row| row.value.clone())
                .collect()
        };

        let mut provided = std::collections::BTreeMap::new();
        provided.insert(
            PROCESS_DAEMON_DUMPABLE.to_owned(),
            CapabilityEvidence {
                source: ProofSource::Measured,
                provider: lillux::process_control::HOST_PROVIDER.to_owned(),
                basis: "daemon_dumpable: false: the daemon cleared dumpability at start".to_owned(),
            },
        );
        let proven = texts(&report_with(provided, std::collections::BTreeMap::new()));
        assert!(
            proven
                .iter()
                .any(|line| line.contains("proves process:daemon_dumpable")),
            "{proven:?}"
        );
        assert!(
            proven.iter().all(|line| !line.contains("cure:")),
            "{proven:?}"
        );

        let mut missing = std::collections::BTreeMap::new();
        missing.insert(
            PROCESS_DAEMON_DUMPABLE.to_owned(),
            "daemon_dumpable: true: the daemon is dumpable; cure: restart the node".to_owned(),
        );
        let refused = texts(&report_with(std::collections::BTreeMap::new(), missing));
        assert!(
            refused
                .iter()
                .any(|line| line.contains("cannot prove process:daemon_dumpable")),
            "{refused:?}"
        );
        assert!(
            refused.iter().any(
                |line| line.contains("cannot prove") && line.contains("cure: restart the node")
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn replay_reset_reporting_distinguishes_current_and_skipped_epochs() {
        use ryeos_state::operational::{ReplayIndexResetReport, ReplayIndexResetScope};
        for (scope, expected) in [
            (ReplayIndexResetScope::Unchanged, "unchanged"),
            (
                ReplayIndexResetScope::AllReplayRecords,
                "retire all replay rows, including provider-call rows",
            ),
            (
                ReplayIndexResetScope::AbsentStore,
                "no operational store; the next start creates a fresh one",
            ),
        ] {
            let report = ReplayIndexResetReport {
                stored_epoch: 1,
                current_epoch: 3,
                scope,
            };
            assert!(replay_reset_summary(report).contains(expected));
            let encoded = serde_json::to_value(report).unwrap();
            assert_eq!(encoded["stored_epoch"], 1);
            assert_eq!(encoded["current_epoch"], 3);
        }
    }

    fn execution_history_reset_args(dry_run: bool, confirm: bool) -> ExecutionHistoryResetArgs {
        ExecutionHistoryResetArgs {
            app_root: None,
            include_project_heads: false,
            confirm,
            confirm_project_heads: false,
            dry_run,
            json: false,
            schema_cut_from: None,
            schema_cut_to: None,
            discard_unreadable_lifetime_fence_after_reboot: false,
        }
    }

    #[test]
    fn the_hinted_runtime_epoch_cut_command_parses_and_validates_without_project_heads() {
        use clap::Parser as _;
        let hinted = ryeos_app::execution_history_reset::runtime_epoch_cutover_command(141, 142);
        let words = hinted
            .strip_prefix("ryeos node reset execution-history ")
            .expect("the hint names the reset verb")
            .split_whitespace();
        let args = ExecutionHistoryResetArgs::try_parse_from(words).unwrap();
        args.validate().unwrap();
        assert!(args.confirm && !args.include_project_heads && !args.confirm_project_heads);
        assert_eq!(
            (args.schema_cut_from, args.schema_cut_to),
            (Some(141), Some(142))
        );
        // The epoch-free hint is valid on its own too.
        let plain = ExecutionHistoryResetArgs::try_parse_from(["--confirm"]).unwrap();
        plain.validate().unwrap();
        assert_eq!(
            ryeos_app::execution_history_reset::EXECUTION_HISTORY_RESET_COMMAND,
            "ryeos node reset execution-history --confirm"
        );
    }

    #[test]
    fn the_default_bundle_source_is_the_tree_beside_the_binary() {
        let prefix = tempfile::tempdir().unwrap();
        let binary = prefix.path().join("bin").join("ryeos");
        assert_eq!(
            bundle_source_beside(&binary).unwrap(),
            prefix.path().join("share").join("ryeos")
        );
        assert_eq!(
            bundle_source_beside(Path::new("/usr/bin/ryeos")).unwrap(),
            PathBuf::from("/usr/share/ryeos")
        );
        let error = bundle_source_beside(Path::new("/opt/target/debug/ryeos"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("pass --source"), "{error}");
    }

    #[test]
    fn an_explicit_bundle_source_is_taken_as_given() {
        let explicit = PathBuf::from("/opt/ryeos");
        assert_eq!(
            resolve_bundle_source(Some(explicit.clone())).unwrap(),
            explicit
        );
    }

    #[test]
    fn byte_sizes_take_bytes_or_a_unit() {
        assert_eq!(parse_byte_size("8589934592"), Ok(8 << 30));
        assert_eq!(parse_byte_size("8GiB"), Ok(8 << 30));
        assert_eq!(parse_byte_size("512 MiB"), Ok(512 << 20));
        assert_eq!(parse_byte_size("2GB"), Ok(2_000_000_000));
        assert_eq!(parse_byte_size("64KiB"), Ok(64 << 10));
        assert_eq!(parse_byte_size("1TiB"), Ok(1 << 40));
        assert_eq!(parse_byte_size("100B"), Ok(100));
        for refused in [
            "",
            "GiB",
            "1.5GiB",
            "8 gib",
            "8  GiB",
            "8XB",
            "-1",
            "99999999999TiB",
        ] {
            assert!(
                parse_byte_size(refused).is_err(),
                "`{refused}` must be refused"
            );
        }
    }

    #[test]
    fn host_setup_takes_the_memory_ceiling_in_human_units() {
        use clap::Parser as _;
        let args = NodeHostSetupArgs::try_parse_from([
            "--confirm",
            "--node-memory-bytes",
            "8GiB",
            "--node-processes",
            "512",
            "--controller-reserve-bytes",
            "512MiB",
            "--controller-oom-score-adj",
            "-500",
        ])
        .unwrap();
        assert_eq!(args.node_memory_bytes, 8 << 30);
        assert_eq!(args.node_processes, 512);
        assert_eq!(args.controller_reserve_bytes, 512 << 20);
        assert_eq!(args.controller_oom_score_adj, -500);
    }

    #[test]
    fn host_setup_requires_the_reserve_and_oom_score() {
        use clap::Parser as _;
        for missing in ["--controller-reserve-bytes", "--controller-oom-score-adj"] {
            let mut argv = vec![
                "--confirm",
                "--node-memory-bytes",
                "1GiB",
                "--node-processes",
                "512",
                "--controller-reserve-bytes",
                "128MiB",
                "--controller-oom-score-adj",
                "-500",
            ];
            let at = argv.iter().position(|arg| *arg == missing).unwrap();
            argv.drain(at..at + 2);
            assert!(
                NodeHostSetupArgs::try_parse_from(argv).is_err(),
                "{missing}"
            );
        }
    }

    /// The administrator step's argv keeps the exact shape the installed
    /// sudoers rule admits: `host-provision --app-root <root>
    /// --controller-account-json <one token> --node-resources-json <one
    /// token>`, with the optional publisher token last. Every JSON value is one
    /// token with no spaces, and no other argument is added.
    #[test]
    fn host_provision_argv_keeps_the_sudoers_shape() {
        let account: lillux::ControllerAccount = serde_json::from_value(
            serde_json::json!({"implementation": "unix", "uid": 1000, "gid": 998}),
        )
        .unwrap();
        let resources = lillux::NodeHostResources {
            maximum_memory_bytes: 4294967296,
            maximum_processes: 512,
            controller_reserve_bytes: 536870912,
            controller_oom_score_adj: -500,
        };
        let argv = host_provision_arguments(
            Path::new("/home/leo/ryeos-rm/probe/app"),
            &account,
            &resources,
            None,
        )
        .unwrap();
        let argv: Vec<&str> = argv.iter().map(|arg| arg.to_str().unwrap()).collect();
        assert_eq!(
            [argv[0], argv[1], argv[2], argv[3], argv[5]],
            [
                "host-provision",
                "--app-root",
                "/home/leo/ryeos-rm/probe/app",
                "--controller-account-json",
                "--node-resources-json",
            ]
        );
        assert_eq!(argv.len(), 7);
        for token in [argv[4], argv[6]] {
            assert!(
                !token.is_empty() && !token.contains(char::is_whitespace),
                "{token}"
            );
        }
        assert_eq!(
            lillux::NodeHostResources::from_json(argv[6]).unwrap(),
            resources
        );
    }

    #[test]
    fn host_setup_refuses_an_oom_score_outside_the_range_typed() {
        let resources = lillux::NodeHostResources {
            maximum_memory_bytes: 1073741824,
            maximum_processes: 512,
            controller_reserve_bytes: 134217728,
            controller_oom_score_adj: -1000,
        };
        assert_eq!(
            resources.validate().unwrap_err().code(),
            "node_resources_oom_score_outside_range"
        );
    }

    fn policy_generation_reset_args(confirm: bool) -> NodePolicyGenerationResetArgs {
        NodePolicyGenerationResetArgs {
            source: Some(PathBuf::from("/usr/share/ryeos")),
            node_profile: "standard".to_string(),
            host_class: "local".to_string(),
            trust_files: Vec::new(),
            substrate_image_digest: None,
            app_root: None,
            keep_sections: Vec::new(),
            reset_sections: Vec::new(),
            invalidate_bindings: Vec::new(),
            confirm,
            json: false,
        }
    }

    #[test]
    fn policy_generation_schema_cut_requires_explicit_confirmation() {
        assert!(policy_generation_reset_args(false).validate().is_err());
        assert!(policy_generation_reset_args(true).validate().is_ok());

        let mut invalid = policy_generation_reset_args(true);
        invalid.node_profile = "../standard".to_string();
        assert!(invalid.validate().is_err());

        let mut noncanonical = policy_generation_reset_args(true);
        noncanonical.host_class = "Local".to_string();
        assert!(noncanonical.validate().is_err());
    }

    #[test]
    fn init_takes_a_host_class_only_with_a_node_profile() {
        use clap::Parser as _;
        let parsed =
            InitArgs::try_parse_from(["--node-profile", "core", "--host-class", "hosted"]).unwrap();
        assert_eq!(parsed.host_class.as_deref(), Some("hosted"));
        assert!(InitArgs::try_parse_from(["--host-class", "hosted"]).is_err());
    }

    #[test]
    fn init_takes_a_supplied_operator_key() {
        use clap::Parser as _;
        let parsed = InitArgs::try_parse_from([
            "--node-profile",
            "core",
            "--host-class",
            "local",
            "--operator-key",
            "/keys/roadmap-operator.pem",
            "--operator-custody",
            "file",
            "--non-interactive",
        ])
        .unwrap();
        assert_eq!(
            parsed.operator_key.as_deref(),
            Some(Path::new("/keys/roadmap-operator.pem"))
        );
        assert_eq!(parsed.operator_custody.as_deref(), Some("file"));
        assert!(
            InitArgs::try_parse_from([
                "--node-profile",
                "core",
                "--host-class",
                "local",
                "--operator-custody",
                "file",
            ])
            .is_err(),
            "a custody with no supplied key is refused"
        );
    }

    #[test]
    fn execution_history_reset_requires_destructive_confirmation() {
        assert!(execution_history_reset_args(true, false).validate().is_ok());
        assert!(
            execution_history_reset_args(false, false)
                .validate()
                .is_err()
        );
        assert!(execution_history_reset_args(false, true).validate().is_ok());
    }

    #[test]
    fn project_head_cutover_requires_its_own_explicit_confirmation() {
        let mut args = execution_history_reset_args(false, true);
        args.include_project_heads = true;
        assert!(args.validate().is_err());

        args.confirm_project_heads = true;
        assert!(args.validate().is_ok());

        let mut preview = execution_history_reset_args(true, false);
        preview.include_project_heads = true;
        assert!(preview.validate().is_ok());
    }

    #[test]
    fn revision_skew_compares_running_and_installed_daemon() {
        assert!(!is_revision_skew(
            Some("abc123def456"),
            Some("abc123def456")
        ));
        assert!(is_revision_skew(Some("oldsha000000"), Some("newsha111111")));
        assert!(is_revision_skew(None, Some("abc123def456")));

        // A CLI built at another revision is irrelevant. If the installed
        // daemon revision cannot be read, this signal cannot claim skew.
        assert!(!is_revision_skew(Some("abc123def456"), None));
        assert!(!is_revision_skew(None, None));
        assert!(!is_revision_skew(Some("abc123def456"), Some("unknown")));
    }

    #[test]
    fn installed_revision_output_is_bounded_and_single_token() {
        assert_eq!(
            parse_installed_revision(b"331b98afb3b5\n").as_deref(),
            Some("331b98afb3b5")
        );
        assert_eq!(parse_installed_revision(b"unknown\n"), None);
        assert_eq!(parse_installed_revision(b"two revisions\n"), None);
        assert_eq!(parse_installed_revision(&[b'a'; 129]), None);
    }

    fn doctor_grant(
        seed: u8,
        expires_at: ryeos_node_runtime::identity::GrantExpiry,
    ) -> ryeos_node_runtime::identity::GrantFileInspection {
        use ryeos_node_runtime::identity::{
            AuthorizedBy, AuthorizedKeyPrincipalClass, GrantFileInspection, GrantFileState,
            VerifiedAuthorizedKeyGrant,
        };
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]).public_key();
        let fingerprint = lillux::signature::compute_fingerprint(&key);
        let identity: ryeos_node_runtime::identity::PrincipalId =
            format!("pid:v1:{}", "7".repeat(64)).parse().unwrap();
        GrantFileInspection {
            name: fingerprint.clone(),
            state: GrantFileState::Current(Box::new(VerifiedAuthorizedKeyGrant {
                public_key: key,
                content: ryeos_node_runtime::identity::GrantContent::direct_any(
                    identity.clone(),
                    format!("grant-{seed}"),
                    &["ryeos.execute.service.vault/list".to_owned()],
                ),
                principal_class: AuthorizedKeyPrincipalClass::RemoteNode,
                configured_origin_site_id: Some("site:source".to_owned()),
                source_file_hash: "0".repeat(64),
                fingerprint,
                issued: ryeos_node_runtime::identity::Issuance::passed_on(
                    identity,
                    &"a".repeat(64),
                ),
                created_at: "2026-01-01T00:00:00Z".to_owned(),
                expires_at,
                authorized_by: AuthorizedBy::principal_request(&"a".repeat(64), None),
            })),
        }
    }

    #[test]
    fn doctor_names_a_revoked_operator_grant_as_no_admitted_operator() {
        use ryeos_node_runtime::grant_revocation::{
            GrantTombstone, TombstoneInspection, TombstoneState,
        };
        use ryeos_node_runtime::identity::GrantExpiry;
        let operator_grant = doctor_grant(7, GrantExpiry::None);
        let operator = operator_grant.name.clone();
        let tombstone = |fingerprint: &str| TombstoneInspection {
            name: "t".to_owned(),
            state: TombstoneState::Sound(Box::new(GrantTombstone {
                schema_version: 1,
                fingerprint: fingerprint.to_owned(),
                grant_digest: "b".repeat(64),
                revoked_at: "2026-12-01T00:00:00Z".to_owned(),
                revoked_by: operator.clone(),
                reason: "signer revoked in the trust registry".to_owned(),
            })),
        };
        // Revoked and no current grant: no admitted operator remains.
        assert!(operator_grant_revoked(
            &[],
            &[tombstone(&operator)],
            Some(&operator)
        ));
        // A current grant (re-issued after rotation or re-init) clears it.
        assert!(!operator_grant_revoked(
            &[operator_grant],
            &[tombstone(&operator)],
            Some(&operator)
        ));
        // Another key's tombstone, or no tombstone, is not this fault.
        assert!(!operator_grant_revoked(
            &[],
            &[tombstone("other")],
            Some(&operator)
        ));
        assert!(!operator_grant_revoked(&[], &[], Some(&operator)));
        assert!(!operator_grant_revoked(&[], &[tombstone(&operator)], None));
    }

    #[test]
    fn doctor_grant_report_lists_expired_expiring_stale_and_invalid_grants() {
        use ryeos_node_runtime::identity::{
            AuthorizedKeyError, GrantExpiry, GrantFileInspection, GrantFileState,
        };
        let now = 1_000_000;
        let inspections = vec![
            doctor_grant(1, GrantExpiry::At(now - 1)),
            doctor_grant(2, GrantExpiry::At(now + 100)),
            doctor_grant(3, GrantExpiry::At(now + 10_000)),
            doctor_grant(4, GrantExpiry::None),
            GrantFileInspection {
                name: "old".to_owned(),
                state: GrantFileState::Stale(AuthorizedKeyError::StaleSchema {
                    fingerprint: "old".to_owned(),
                    seen: 2,
                    admitted: 3,
                }),
            },
            GrantFileInspection {
                name: "broken".to_owned(),
                state: GrantFileState::Invalid("tampered key file".to_owned()),
            },
        ];
        let report = grant_report(&inspections, 3_600, now);
        assert_eq!(report.grants, 6);
        assert_eq!(report.expired.len(), 1);
        assert_eq!(report.expiring.len(), 1);
        assert_eq!(report.stale.len(), 1);
        assert_eq!(report.invalid.len(), 1);
        assert_eq!(report.inventory.len(), 4);
        assert_eq!(report.inventory[0]["scope_count"], 1);
        assert_eq!(report.inventory[0]["label"], "grant-1");
        assert!(
            report.inventory[0]["principal"]
                .as_str()
                .unwrap()
                .ends_with("@site:source")
        );
        assert!(report.wildcard_holders.is_empty());
        assert_eq!(report.stale[0]["error_code"], "grant_schema_stale");
        let revoked = grant_report(
            &[GrantFileInspection {
                name: "gone".to_owned(),
                state: GrantFileState::Stale(AuthorizedKeyError::Revoked {
                    fingerprint: "gone".to_owned(),
                    grant_digest: "a".repeat(64),
                    revoked_at: "2026-11-14T00:00:00Z".to_owned(),
                    revoked_by: "fp:op".to_owned(),
                    reason: "lost".to_owned(),
                }),
            }],
            3_600,
            now,
        );
        assert!(revoked.stale.is_empty(), "a tombstoned file is not stale");
        assert_eq!(revoked.revoked_on_disk.len(), 1);
        assert!(
            report.expired[0]["fix"]
                .as_str()
                .unwrap()
                .contains("ryeos renew-key")
        );
    }

    /// The error chain of a verb refused by another process's upgrade apply.
    fn is_upgrade_in_progress(error: &anyhow::Error) -> bool {
        error
            .downcast_ref::<ryeos_node::upgrade_lock::UpgradeInProgress>()
            .is_some_and(|held| held.code() == ryeos_node::upgrade_lock::CODE_UPGRADE_IN_PROGRESS)
    }

    #[test]
    fn start_and_policy_apply_are_refused_while_an_upgrade_apply_is_paused_and_pass_after() {
        let root = tempfile::tempdir().unwrap();
        // A holder this process did not register as its own apply: another
        // process holding the lock between two steps looks the same.
        let held = lillux::ExactExclusiveFileLock::acquire(&ryeos_node::upgrade_lock::lock_path(
            root.path(),
        ))
        .unwrap();
        let console = crate::tty::Console::new(crate::tty::TerminalCapabilities::plain(80));
        let app_root = root.path().to_str().unwrap().to_owned();
        let start_argv: Vec<String> = vec!["--app-root".to_owned(), app_root.clone()];
        let apply_argv: Vec<String> = vec![
            "external_content".to_owned(),
            root.path()
                .join("missing-policy.yaml")
                .display()
                .to_string(),
            "--app-root".to_owned(),
            app_root,
        ];
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let error = runtime
            .block_on(run_start_command(&start_argv, &console))
            .unwrap_err();
        assert!(is_upgrade_in_progress(&error), "{error:#}");
        let error = run_node_policy_apply_command(&apply_argv, &console).unwrap_err();
        assert!(is_upgrade_in_progress(&error), "{error:#}");

        drop(held);
        // The verbs may still fail on an empty root; the upgrade check no
        // longer refuses them.
        if let Err(error) = runtime.block_on(run_start_command(&start_argv, &console)) {
            assert!(!is_upgrade_in_progress(&error), "{error:#}");
        }
        let error = run_node_policy_apply_command(&apply_argv, &console).unwrap_err();
        assert!(!is_upgrade_in_progress(&error), "{error:#}");
    }
}
