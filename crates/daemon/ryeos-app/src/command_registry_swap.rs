//! The live command registry and its rebuild-and-swap.
//!
//! The registry the daemon routes tokens through is held in a
//! [`CommandRegistryCell`]. A reader takes one snapshot per operation with
//! [`CommandRegistryCell::current`] and keeps it to the end, so a command
//! already running continues under the registry it started with even when a
//! grant or revocation swaps in a new one.
//!
//! [`rebuild_command_registry`] changes the registry in a strict order: build
//! the complete new registry from the grants as they would stand after the
//! change, using the same node-config loader startup uses; refuse without any
//! write if that build fails; write the grant record or tombstone; swap the
//! cell; record the change as node evidence. One process-wide lock serializes
//! rebuilds so two changes cannot interleave.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use arc_swap::ArcSwap;
use ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority;
use ryeos_runtime::CommandRegistry;
use serde::Serialize;
use serde_json::json;

use crate::command_registration_grant::{
    CommandRegistrationGrant, GrantHistory, GrantRefusal, load_grant_history, revoke_grant,
    write_grant,
};
use crate::node_config::loader::ExcludedCommand;
use crate::state::AppState;

/// A swappable holder of the live registry. Clones of the state share one
/// cell, so a swap is seen by every clone.
pub struct CommandRegistryCell {
    inner: ArcSwap<CommandRegistry>,
}

impl CommandRegistryCell {
    pub fn new(registry: CommandRegistry) -> Arc<Self> {
        Arc::new(Self {
            inner: ArcSwap::from_pointee(registry),
        })
    }

    /// The registry in force now. Callers take this once per operation and
    /// use the one snapshot throughout.
    pub fn current(&self) -> Arc<CommandRegistry> {
        self.inner.load_full()
    }

    fn replace(&self, registry: CommandRegistry) {
        self.inner.store(Arc::new(registry));
    }
}

/// One change to the set of live grants.
#[derive(Debug, Clone)]
pub enum RegistryChange {
    Grant(CommandRegistrationGrant),
    Revoke {
        grant_id: String,
        /// `fp:<hex>` of the key that asked.
        revoked_by: String,
        reason: String,
        /// UTC timestamp recorded in the tombstone.
        now_iso: String,
    },
}

/// Why a rebuild did not change the registry. In every case the old registry
/// is still in force.
#[derive(Debug, thiserror::Error)]
pub enum RebuildRefusal {
    #[error("command_registry_rebuild_grants: {0}")]
    Grants(GrantRefusal),
    #[error("command_registry_rebuild_unknown_grant: no live grant `{grant_id}`")]
    UnknownGrant { grant_id: String },
    #[error("command_registry_rebuild_failed: {0}")]
    Build(String),
    #[error("command_registry_rebuild_write_failed: {0}")]
    Write(GrantRefusal),
}

/// What a completed swap did.
#[derive(Debug, Clone, Serialize)]
pub struct SwapReport {
    /// `grant` or `revoke`.
    pub change: &'static str,
    pub grant_id: String,
    pub bundle: String,
    /// Caps added by a grant, or removed by a revocation.
    pub caps: Vec<String>,
    pub commands_before: usize,
    pub commands_after: usize,
    pub commands_added: Vec<String>,
    pub commands_removed: Vec<String>,
    pub registry_digest_before: String,
    pub registry_digest_after: String,
    /// Bundle commands left out of the new registry because their grant was
    /// revoked or is void (`bundle_command_registration_revoked`). The rest
    /// of each bundle is still registered.
    pub excluded_commands: Vec<ExcludedCommand>,
    /// Commands already running keep the registry they started under.
    pub running_snapshots_continue: bool,
    pub note: String,
    /// False when the swap happened but the evidence event could not be
    /// appended; the failure is logged.
    pub audit_recorded: bool,
}

static REBUILD_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn lock_rebuilds() -> MutexGuard<'static, ()> {
    REBUILD_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Builds the complete registry for a grant history, with the commands the
/// build left out.
type RegistryBuilder<'a> =
    &'a dyn Fn(&AppState, &GrantHistory) -> anyhow::Result<(CommandRegistry, Vec<ExcludedCommand>)>;

/// The startup build: the node-config loader scans the app root and every
/// installed bundle with the grants given, and the registry is built from the
/// command records it admits under the node's command-registration policy.
fn build_from_node_config(
    state: &AppState,
    history: &GrantHistory,
) -> anyhow::Result<(CommandRegistry, Vec<ExcludedCommand>)> {
    let authority = state
        .node_policy
        .require::<CommandRegistrationAuthority>()?;
    let (snapshot, excluded) = crate::node_config::loader::NodeConfigLoader {
        app_root: &state.config.app_root,
        trust_store: state.engine.trust_store(),
    }
    .load_full_reporting(
        &crate::node_config::NodeConfigTable::new(),
        &state.node_config.bundles,
        authority,
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        history,
    )?;
    Ok((
        CommandRegistry::from_records(&snapshot.commands, &authority.runtime_policy())?,
        excluded,
    ))
}

/// Apply `change`, rebuild the registry, and swap it in. Blocking: call it
/// from a blocking context.
pub fn rebuild_command_registry(
    state: &AppState,
    change: RegistryChange,
) -> Result<SwapReport, RebuildRefusal> {
    // A grant's caps must be required caps of the node's claim rules; the
    // check runs before anything is built or written.
    if let RegistryChange::Grant(grant) = &change {
        let authority = state
            .node_policy
            .require::<CommandRegistrationAuthority>()
            .map_err(|error| RebuildRefusal::Build(format!("{error:#}")))?;
        crate::command_registration_grant::validate_grant_caps(authority, &grant.caps)
            .map_err(RebuildRefusal::Grants)?;
    }
    rebuild_with(state, change, &build_from_node_config)
}

fn rebuild_with(
    state: &AppState,
    change: RegistryChange,
    build: RegistryBuilder<'_>,
) -> Result<SwapReport, RebuildRefusal> {
    let _serialized = lock_rebuilds();
    let app_root = &state.config.app_root;
    let node_key = state.identity.signing_key();
    let before = state.command_registry.current();

    // (a) the grant history as it would stand after the change
    let mut history =
        load_grant_history(app_root, &node_key.verifying_key()).map_err(RebuildRefusal::Grants)?;
    let (kind, grant_id, bundle, caps) = match &change {
        RegistryChange::Grant(grant) => {
            grant.validate_shape().map_err(RebuildRefusal::Grants)?;
            let id = grant.id().map_err(RebuildRefusal::Grants)?;
            if !history.live.contains(grant) {
                history.live.push(grant.clone());
            }
            ("grant", id, grant.bundle.clone(), grant.caps.clone())
        }
        RegistryChange::Revoke { grant_id, .. } => {
            let position = history
                .live
                .iter()
                .position(|grant| grant.id().is_ok_and(|id| id == *grant_id))
                .ok_or_else(|| RebuildRefusal::UnknownGrant {
                    grant_id: grant_id.clone(),
                })?;
            let removed = history.live.remove(position);
            // The withdrawn grant stays in the history, so the build leaves
            // out the commands it covered instead of refusing the load.
            history.revoked.push((grant_id.clone(), removed.clone()));
            ("revoke", grant_id.clone(), removed.bundle, removed.caps)
        }
    };

    // (b) verify: the complete new registry must build; nothing is written
    // and the old registry stays in force when it does not
    let (rebuilt, excluded_commands) =
        build(state, &history).map_err(|error| RebuildRefusal::Build(format!("{error:#}")))?;
    crate::node_config::loader::log_excluded_commands(&excluded_commands);

    // (c) only now record the change
    match &change {
        RegistryChange::Grant(grant) => {
            write_grant(app_root, node_key, grant).map_err(RebuildRefusal::Write)?;
        }
        RegistryChange::Revoke {
            grant_id,
            revoked_by,
            reason,
            now_iso,
        } => {
            revoke_grant(app_root, node_key, grant_id, revoked_by, reason, now_iso)
                .map_err(RebuildRefusal::Write)?;
        }
    }

    // (d) swap
    let before_names = command_names(&before);
    let after_names = command_names(&rebuilt);
    let digest_before = registry_digest(&before);
    let digest_after = registry_digest(&rebuilt);
    let commands_after = rebuilt.all_commands().len();
    state.command_registry.replace(rebuilt);

    let note = if kind == "revoke" {
        "Commands already running keep the registry they started under; only operations that \
         start after this swap stop seeing the revoked bundle's commands."
    } else {
        "Commands already running keep the registry they started under; operations that start \
         after this swap see the newly granted commands."
    };
    let mut report = SwapReport {
        change: kind,
        grant_id,
        bundle,
        caps,
        commands_before: before.all_commands().len(),
        commands_after,
        commands_added: after_names.difference(&before_names).cloned().collect(),
        commands_removed: before_names.difference(&after_names).cloned().collect(),
        registry_digest_before: digest_before,
        registry_digest_after: digest_after,
        excluded_commands,
        running_snapshots_continue: true,
        note: note.to_owned(),
        audit_recorded: false,
    };

    // (e) evidence
    report.audit_recorded = match append_swap_event(state, &report) {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                grant_id = %report.grant_id,
                "command registry swapped but its evidence event was not recorded"
            );
            false
        }
    };
    Ok(report)
}

fn command_names(registry: &CommandRegistry) -> BTreeSet<String> {
    registry
        .all_commands()
        .iter()
        .map(|command| command.name.clone())
        .collect()
}

/// Digest of the registry's commands in order, so two registries with the
/// same commands share one digest.
fn registry_digest(registry: &CommandRegistry) -> String {
    let body: Vec<_> = registry
        .all_commands()
        .iter()
        .map(|command| (&command.name, command))
        .collect();
    let bytes = serde_json::to_vec(&body).unwrap_or_default();
    lillux::sha256_hex(&bytes)
}

const AUDIT_EVENT_KIND: &str = "command_registration";
const AUDIT_CHAIN_ID: &str = "command-registry";
const AUDIT_EVENT_TYPE: &str = "command_registry_swapped";
const AUDIT_EXCLUDED_EVENT_TYPE: &str = "command_registry_commands_excluded";
const AUDIT_SCHEMA_VERSION: u32 = 1;

/// Append the swap to the node-owned event chain the daemon uses for its own
/// evidence, under the reserved node pseudo-bundle.
fn append_swap_event(state: &AppState, report: &SwapReport) -> anyhow::Result<()> {
    append_audit_event(
        state,
        AUDIT_EVENT_TYPE,
        json!({
                "change": report.change,
                "grant_id": report.grant_id,
                "bundle": report.bundle,
                "caps": report.caps,
                "commands_before": report.commands_before,
                "commands_after": report.commands_after,
                "commands_added": report.commands_added,
                "commands_removed": report.commands_removed,
                "excluded_commands": report.excluded_commands,
                "registry_digest_before": report.registry_digest_before,
                "registry_digest_after": report.registry_digest_after,
        }),
    )
}

/// Record the commands a start left out of the registry
/// (`bundle_command_registration_revoked`) on the same event chain the swap
/// evidence uses. Nothing is appended when none were excluded.
pub fn append_exclusion_event(
    state: &AppState,
    excluded: &[ExcludedCommand],
) -> anyhow::Result<()> {
    if excluded.is_empty() {
        return Ok(());
    }
    append_audit_event(
        state,
        AUDIT_EXCLUDED_EVENT_TYPE,
        json!({ "excluded_commands": excluded }),
    )
}

fn append_audit_event(
    state: &AppState,
    event_type: &str,
    payload: serde_json::Value,
) -> anyhow::Result<()> {
    state
        .state_store
        .append_daemon_bundle_event_at_current_head(ryeos_state::BundleEventAppendRequest {
            effective_bundle_id: crate::admission_events::ADMISSION_BUNDLE_ID.to_string(),
            bundle_id: None,
            event_kind: AUDIT_EVENT_KIND.to_string(),
            chain_id: AUDIT_CHAIN_ID.to_string(),
            event_type: event_type.to_string(),
            schema_version: AUDIT_SCHEMA_VERSION,
            payload,
            expected_chain_head_hash: None,
            idempotency_key: None,
            correlation_id: None,
            causation_id: None,
            attribution: ryeos_state::objects::BundleEventAttribution {
                actor: Some("ryeos-daemon".to_string()),
                tool: None,
                executor: Some("command-registry".to_string()),
                site: None,
            },
            attachments: vec![],
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ryeos_runtime::{CommandDef, CommandDispatch};

    fn command(name: &str) -> CommandDef {
        CommandDef {
            name: name.into(),
            tokens: vec![name.into()],
            description: "test".into(),
            aliases: vec![],
            help: None,
            arguments: vec![],
            forms: vec![],
            sensitive_fields: vec![],
            defaults: BTreeMap::new(),
            parameter_binding: None,
            control_flags: vec![],
            project: None,
            dispatch: CommandDispatch::Group,
            source_file: std::path::PathBuf::new(),
            provenance: Default::default(),
        }
    }

    fn grant(bundle: &str, nonce: char) -> CommandRegistrationGrant {
        CommandRegistrationGrant {
            schema: crate::command_registration_grant::GRANT_SCHEMA.to_owned(),
            nonce: nonce.to_string().repeat(32),
            bundle: bundle.to_owned(),
            publisher: format!("fp:{}", "a".repeat(64)),
            caps: vec!["cap.a".to_owned()],
            granted_by: format!("fp:{}", "9".repeat(64)),
            request_digest: "cd".repeat(32),
            request_document_digest: None,
        }
    }

    /// A builder that yields `base` plus one command per live grant, named
    /// for the grant's bundle.
    fn grant_builder(
        base: &'static [&'static str],
    ) -> impl Fn(&AppState, &GrantHistory) -> anyhow::Result<(CommandRegistry, Vec<ExcludedCommand>)>
    {
        move |_, history| {
            let mut names: Vec<String> = base.iter().map(|name| (*name).to_owned()).collect();
            names.extend(
                history
                    .live
                    .iter()
                    .map(|grant| format!("{}-cmd", grant.bundle)),
            );
            let records: Vec<_> = names.iter().map(|name| command(name)).collect();
            // A revoked grant's command is left out and reported, as the
            // node-config loader does while the command still ships.
            let excluded = history
                .revoked
                .iter()
                .map(|(id, grant)| ExcludedCommand {
                    code: crate::node_config::loader::EXCLUDED_COMMAND_CODE,
                    bundle: grant.bundle.clone(),
                    command: format!("{}-cmd", grant.bundle),
                    source_file: std::path::PathBuf::new(),
                    missing_cap: "cap.a".to_owned(),
                    grant_ids: vec![id.clone()],
                })
                .collect();
            Ok((
                CommandRegistry::from_records(&records, &Default::default())?,
                excluded,
            ))
        }
    }

    fn names(registry: &CommandRegistry) -> Vec<String> {
        registry
            .all_commands()
            .iter()
            .map(|c| c.name.clone())
            .collect()
    }

    #[test]
    fn a_failed_build_keeps_the_old_registry_and_writes_no_record() {
        let root = tempfile::TempDir::new().unwrap();
        let (_store, state) = crate::state::test_support::build(root.path()).unwrap();
        let failing = |_: &AppState,
                       _: &GrantHistory|
         -> anyhow::Result<(CommandRegistry, Vec<ExcludedCommand>)> {
            anyhow::bail!("a bundle command item failed to load")
        };
        let refusal =
            rebuild_with(&state, RegistryChange::Grant(grant("tools", '1')), &failing).unwrap_err();
        assert!(matches!(refusal, RebuildRefusal::Build(_)));
        assert!(state.command_registry.current().all_commands().is_empty());
        let grants = crate::command_registration_grant::load_grants(
            &state.config.app_root,
            &state.identity.signing_key().verifying_key(),
        )
        .unwrap();
        assert!(grants.is_empty());
    }

    #[test]
    fn a_grant_swaps_and_an_earlier_snapshot_keeps_the_old_registry() {
        let root = tempfile::TempDir::new().unwrap();
        let (_store, state) = crate::state::test_support::build(root.path()).unwrap();
        let snapshot = state.command_registry.current();
        let report = rebuild_with(
            &state,
            RegistryChange::Grant(grant("tools", '1')),
            &grant_builder(&[]),
        )
        .unwrap();
        assert_eq!(report.commands_added, vec!["tools-cmd".to_owned()]);
        assert!(report.running_snapshots_continue);
        assert!(snapshot.all_commands().is_empty());
        assert_eq!(
            names(&state.command_registry.current()),
            vec!["tools-cmd".to_owned()]
        );
    }

    #[test]
    fn a_revoke_removes_exactly_the_granted_commands() {
        let root = tempfile::TempDir::new().unwrap();
        let (_store, state) = crate::state::test_support::build(root.path()).unwrap();
        let builder = grant_builder(&[]);
        let tools = grant("tools", '1');
        let other = grant("other", '2');
        rebuild_with(&state, RegistryChange::Grant(tools.clone()), &builder).unwrap();
        rebuild_with(&state, RegistryChange::Grant(other), &builder).unwrap();
        let held = state.command_registry.current();
        let report = rebuild_with(
            &state,
            RegistryChange::Revoke {
                grant_id: tools.id().unwrap(),
                revoked_by: format!("fp:{}", "9".repeat(64)),
                reason: "no longer wanted".into(),
                now_iso: "2026-12-01T00:00:00Z".into(),
            },
            &builder,
        )
        .unwrap();
        assert_eq!(report.commands_removed, vec!["tools-cmd".to_owned()]);
        assert_eq!(
            names(&state.command_registry.current()),
            vec!["other-cmd".to_owned()]
        );
        assert_eq!(held.all_commands().len(), 2);
    }

    #[test]
    fn a_revoke_while_the_command_still_ships_succeeds_and_names_the_exclusion() {
        let root = tempfile::TempDir::new().unwrap();
        let (_store, state) = crate::state::test_support::build(root.path()).unwrap();
        let builder = grant_builder(&["base"]);
        let tools = grant("tools", '1');
        rebuild_with(&state, RegistryChange::Grant(tools.clone()), &builder).unwrap();
        let report = rebuild_with(
            &state,
            RegistryChange::Revoke {
                grant_id: tools.id().unwrap(),
                revoked_by: format!("fp:{}", "9".repeat(64)),
                reason: "withdrawn".into(),
                now_iso: "2026-12-01T00:00:00Z".into(),
            },
            &builder,
        )
        .expect("the revoke succeeds");
        // The rest of the registry stays; the revoked command is gone and named.
        assert_eq!(
            names(&state.command_registry.current()),
            vec!["base".to_owned()]
        );
        assert_eq!(report.excluded_commands.len(), 1);
        assert_eq!(report.excluded_commands[0].command, "tools-cmd");
        assert_eq!(report.excluded_commands[0].bundle, "tools");
        assert_eq!(
            report.excluded_commands[0].grant_ids,
            vec![tools.id().unwrap()]
        );
        assert!(report.running_snapshots_continue);
    }

    #[test]
    fn concurrent_rebuilds_serialize() {
        let root = tempfile::TempDir::new().unwrap();
        let (_store, state) = crate::state::test_support::build(root.path()).unwrap();
        let inside = AtomicUsize::new(0);
        let overlaps = AtomicUsize::new(0);
        let builder = |state: &AppState,
                       grants: &GrantHistory|
         -> anyhow::Result<(CommandRegistry, Vec<ExcludedCommand>)> {
            if inside.fetch_add(1, Ordering::SeqCst) != 0 {
                overlaps.fetch_add(1, Ordering::SeqCst);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            inside.fetch_sub(1, Ordering::SeqCst);
            grant_builder(&[])(state, grants)
        };
        std::thread::scope(|scope| {
            for (bundle, nonce) in [("one", '1'), ("two", '2')] {
                let state = &state;
                let builder = &builder;
                scope.spawn(move || {
                    rebuild_with(state, RegistryChange::Grant(grant(bundle, nonce)), builder)
                        .unwrap();
                });
            }
        });
        assert_eq!(overlaps.load(Ordering::SeqCst), 0);
        assert_eq!(state.command_registry.current().all_commands().len(), 2);
    }
}
