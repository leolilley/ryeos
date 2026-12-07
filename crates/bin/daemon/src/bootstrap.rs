use std::fs;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};

use ryeos_engine::AI_DIR;
use ryeos_engine::engine::Engine;
use ryeos_engine::trust::TrustStore;

use crate::config::Config;
use ryeos_app::node_config::{NodeConfigSnapshot, NodeConfigTable};
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_node_runtime::node_policy::{NodePolicySnapshot, NodePolicyTable};

/// Write a node-signed authorized-key TOML for the user key so the CLI
/// can authenticate to the local daemon.
///
/// The daemon's `auth::load_authorized_key()` requires authorized-key
/// Write a node-signed authorized-key TOML entry for the bootstrap
/// operator user. Delegates to the shared `write_authorized_key_toml`
/// so there is exactly one TOML emitter.
fn write_operator_authorized(
    entry_path: &Path,
    operator_key: &lillux::crypto::VerifyingKey,
    node_signing_key: &lillux::crypto::SigningKey,
) -> Result<()> {
    let fp = ryeos_engine::trust::compute_fingerprint(operator_key);
    let key_b64 = base64::engine::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        operator_key.as_bytes(),
    );

    let auth_dir = entry_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("authorized-key path has no parent directory"))?;
    let now = lillux::time::iso8601_now();

    let _path = ryeos_node_runtime::identity::write_authorized_key_toml(
        auth_dir,
        &fp,
        &key_b64,
        &["*".to_string()],
        "operator",
        &fp,
        &now,
        // Initialization has no signed request: the operator who runs it is
        // the principal that asks for their own grant, which never lapses.
        &ryeos_node_runtime::identity::GrantTerms::operator(
            ryeos_node_runtime::identity::AuthorizedBy::principal_request(&fp, None),
        ),
        node_signing_key,
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )?;

    tracing::info!(
        path = %entry_path.display(),
        fingerprint = %fp,
        "wrote node-signed authorized-key entry for user"
    );

    Ok(())
}

// V5.2-CLOSEOUT: sign_unsigned_items + walk helpers deleted.
// Daemon bootstrap is bootstrap-only — must NEVER mutate
// app_root or any operator/publisher-managed bundle.
// To re-sign bundled items, use:
//   ./scripts/populate-bundles.sh --key .dev-keys/PUBLISHER_DEV.pem --owner "RyeOS Development"
// or `ryeos publish <bundle-dir> --key ... --owner ...` for one bundle.
// See docs/operations/signing-bundles.md.

fn create_directory_layout(config: &Config) -> Result<()> {
    // Model B layout: bundles live under .ryeos/bundles/{name}/, node state under .ryeos/node/,
    // runtime state under .ryeos/state/.
    let dirs = [
        // Node identity
        config.app_root.join(AI_DIR).join("node").join("identity"),
        // Node auth
        config
            .app_root
            .join(AI_DIR)
            .join("node")
            .join("auth")
            .join("authorized_keys"),
        // Node vault (sealed secrets)
        config.app_root.join(AI_DIR).join("node").join("vault"),
        // Node config (model routing, etc.)
        config.app_root.join(AI_DIR).join("node").join("config"),
        // Node bundle registrations
        config.app_root.join(AI_DIR).join("node").join("bundles"),
        // Node engine (merged kind schemas cache)
        config
            .app_root
            .join(AI_DIR)
            .join("node")
            .join("engine")
            .join("kinds"),
        // Installed bundles
        config.app_root.join(AI_DIR).join("bundles"),
        // CAS state
        config.runtime_state_dir().join("objects"),
        config.runtime_state_dir().join("locators"),
        config.runtime_state_dir().join("refs"),
    ];
    for dir in &dirs {
        fs::create_dir_all(dir)
            .with_context(|| format!("failed to create directory {}", dir.display()))?;
    }
    let runtime_state = lillux::PinnedDirectory::open_or_create(&config.runtime_state_dir())
        .context("pin initialized runtime-state directory")?;
    runtime_state
        .open_or_create_child(
            std::ffi::OsStr::new(ryeos_engine::roots::DAEMON_STATE_DIR),
            0o700,
        )
        .context("create daemon-state authority")?;
    let recovery = runtime_state
        .open_or_create_child(std::ffi::OsStr::new("recovery"), 0o700)
        .context("create initialized recovery authority")?;
    recovery
        .open_or_create_child(std::ffi::OsStr::new("thread-projection"), 0o700)
        .context("create initialized thread-projection recovery authority")?;
    Ok(())
}

/// Check if the daemon has been initialized (Model B).
///
/// Verifies:
/// - app_root exists
/// - at least one bundle registration exists at `.ryeos/node/bundles/*.yaml`
///
/// No bundle names are checked — the engine is agnostic about what's
/// installed. Any registered bundle contributes its kinds and items.
/// Refuse to start a node that still holds key link files. Key links no
/// longer join a key to an owner; the refusal lists each file (the key it
/// joined, the principal and the expiry) before anything is removed, and
/// names the cure. The files are read for that list only and grant nothing.
/// An absent or empty links directory passes.
fn refuse_retired_key_links(app_root: &std::path::Path) -> Result<()> {
    let found = ryeos_engine::trust::retired_key_links(app_root).map_err(|error| {
        anyhow::anyhow!(
            "{}: the retired key links directory cannot be read: {error}",
            ryeos_engine::trust::KEY_LINKS_RETIRED
        )
    })?;
    if !found.is_empty() {
        bail!(
            "{}",
            ryeos_engine::trust::key_links_retired_message(app_root, &found)
        );
    }
    Ok(())
}

pub fn verify_initialized(config: &Config) -> Result<()> {
    ryeos_node::require_initialized(&config.app_root)?;
    ryeos_node::verify_init_completion(&config.app_root)?
        .context("node has no complete signed initialization transaction")?;

    if !config.node_signing_key_path.exists() {
        tracing::warn!("no node signing key found — signed items will fail to verify");
    }
    Ok(())
}

/// Open the node key and establish it for this process: the opened key, the
/// key file's clear header and the node's verified public identity must all
/// name one key, or the start is refused `node_identity_mismatch`. From here
/// on every trust decision in this process uses the opened key's fingerprint
/// from memory. A public identity that is absent is first written from the
/// opened key, as daemon-local repair writes it. A node with no key file is
/// left to the init checks, which refuse it with their guidance.
pub fn establish_node_identity(config: &Config) -> Result<Option<NodeIdentity>> {
    if !config.node_signing_key_path.exists() {
        return Ok(None);
    }
    let node_identity = NodeIdentity::load(&config.node_signing_key_path)?;
    let identity_path = ryeos_engine::trust::node_public_identity_path(&config.app_root);
    if !identity_path.exists() {
        node_identity.write_public_identity(&identity_path)?;
    }
    ryeos_node_runtime::identity::establish_opened_node_identity(&config.app_root, &node_identity)
        .context("the node identity sources disagree; the daemon does not start")?;
    Ok(Some(node_identity))
}

/// Repair daemon-local artifacts after init-state verification.
///
/// `ryeos init` is the single authoritative path for operator artifacts
/// (operator signing key, operator signer record, official-publisher pinning,
/// bundle install + registration). Daemon startup must NOT recreate or
/// partially substitute for any of those.
///
/// This function:
///   1. Verifies the pinned operator public authority from the signed init
///      completion. Daemon startup never requires the operator private key.
///   2. Verifies the node signing key exists. Missing → fail (we cannot
///      safely regenerate the node key here because doing so would
///      invalidate every record the existing node key signed in the signer
///      registry).
///   3. Repairs daemon-local artifacts only: daemon-local directory
///      layout, default config, vault X25519 keypair, public identity
///      document, node-signed authorized-key entry for the user key.
///
/// Signer registry records are NEVER written here.
pub fn repair_daemon_local(config: &Config) -> Result<()> {
    let completion = ryeos_node::verify_init_completion(&config.app_root)?
        .context("node has no complete signed initialization transaction")?;

    if !config.node_signing_key_path.exists() {
        bail!(
            "node signing key missing at {} — run: ryeos init\n\
             (daemon refuses to regenerate the node key automatically because doing so \
             would invalidate the signer registry records it signed in the app root)",
            config.node_signing_key_path.display()
        );
    }

    let node_identity = NodeIdentity::load(&config.node_signing_key_path)?;

    // ── 2. Daemon-local layout (idempotent) ──
    create_directory_layout(config)?;

    // ── 3. Bootstrap config is operator-init-owned ──
    let config_path = config
        .app_root
        .join(AI_DIR)
        .join("node")
        .join("config.yaml");
    if !config_path.exists() {
        bail!(
            "daemon bootstrap config missing at {} — run: ryeos init",
            config_path.display()
        );
    }

    // ── 4. Public identity (daemon-local; derives from node key) ──
    let identity_path = config
        .app_root
        .join(AI_DIR)
        .join("node")
        .join("identity")
        .join("public-identity.json");
    if !identity_path.exists() {
        node_identity.write_public_identity(&identity_path)?;
        tracing::info!(path = %identity_path.display(), "wrote node public identity");
    }
    ryeos_node_runtime::identity::establish_opened_node_identity(&config.app_root, &node_identity)
        .context("the node identity sources disagree; the daemon does not start")?;

    // ── 4a. Key links no longer join a key to an owner. A node that still
    //    holds their files refuses to start, listing each, until it is cured. ──
    refuse_retired_key_links(&config.app_root)?;

    // ── 4b. Signer registry. A bad record refuses startup with its typed
    //    code. The pinned operator must have a record in it. ──
    let trust_store = TrustStore::load_node_registry(&config.app_root)
        .map_err(|e| anyhow::anyhow!("node signer registry refused ({}): {e}", e.code()))?;
    if trust_store
        .signer(&completion.operator_fingerprint)
        .is_none()
    {
        bail!(
            "pinned operator {} has no signer record in the node registry at {} — run: ryeos init",
            completion.operator_fingerprint,
            ryeos_engine::trust::signers_dir(&config.app_root).display()
        );
    }

    // ── 5. Vault X25519 keypair (daemon-local). Decoupled from node
    //    identity so node-key rotation does not brick the vault. ──
    let vault_dir = config.app_root.join(AI_DIR).join("node").join("vault");
    fs::create_dir_all(&vault_dir)
        .with_context(|| format!("create vault dir {}", vault_dir.display()))?;
    let vault_secret_path = vault_dir.join("private_key.pem");
    let vault_public_path = vault_dir.join("public_key.pem");
    let vault_sk = if vault_secret_path.exists() {
        lillux::vault::read_secret_key(&vault_secret_path)
            .with_context(|| format!("load vault key {}", vault_secret_path.display()))?
    } else {
        let sk = lillux::vault::VaultSecretKey::generate();
        lillux::vault::write_secret_key(&vault_secret_path, &sk)
            .with_context(|| format!("write vault key {}", vault_secret_path.display()))?;
        tracing::info!(path = %vault_secret_path.display(), "generated vault X25519 keypair");
        sk
    };
    lillux::vault::write_public_key(&vault_public_path, &vault_sk.public_key())
        .with_context(|| format!("write vault pubkey {}", vault_public_path.display()))?;

    // ── 6. Node-signed authorized-key entry for the user key
    //    (daemon-local — the file lives under
    //    `<app_root>/.ryeos/node/auth/authorized_keys/`). ──
    fs::create_dir_all(&config.authorized_keys_dir).with_context(|| {
        format!(
            "create authorized_keys dir {}",
            config.authorized_keys_dir.display()
        )
    })?;
    let user_auth_entry = config
        .authorized_keys_dir
        .join(format!("{}.toml", completion.operator_fingerprint));
    if !user_auth_entry.exists() {
        // Repair authenticates the operator from pinned public trust, never
        // by loading operator private custody or substituting the node key.
        let operator = trust_store
            .get(&completion.operator_fingerprint)
            .context("init completion operator is absent from pinned trust")?;
        anyhow::ensure!(
            ryeos_engine::trust::compute_fingerprint(&operator.verifying_key)
                == completion.operator_fingerprint,
            "pinned operator public key disagrees with initialization"
        );
        write_operator_authorized(
            &user_auth_entry,
            &operator.verifying_key,
            node_identity.signing_key(),
        )?;
    }

    Ok(())
}

/// Two-phase node-config bootstrap: shared by daemon-start and standalone paths.
///
/// 1. Phase 1: load bundle section from the app root to determine effective bundle roots.
/// 2. Build the engine with those roots.
/// 3. Phase 2: full node-config scan across all sections → snapshot.
///
/// Trust continuity: the trust store used for node-config verification is
/// the node signer registry (`TrustStore::load_node_registry`). The node key
/// is its implicit root, so daemon-written `kind: node` items verify on next
/// boot without a record; a bad registry record refuses startup.
///
/// Returns the engine, node-config snapshot, and the immutable isolation snapshot
/// selected after runtime admission. A mandatory launch preparer may cause the
/// returned snapshot to capture its selected isolation backend even when the
/// general policy is disabled.
/// Every optional Cargo feature of this daemon, with whether it is compiled
/// in. The capability report lists the compiled ones.
const COMPILED_FEATURES: [(&str, bool); 7] = [
    (
        "crash-qualification-test-support",
        cfg!(feature = "crash-qualification-test-support"),
    ),
    (
        "handoff-test-support",
        cfg!(feature = "handoff-test-support"),
    ),
    ("dev-ui-assets", cfg!(feature = "dev-ui-assets")),
    ("latency-profiling", cfg!(feature = "latency-profiling")),
    ("test-support", cfg!(feature = "test-support")),
    (
        "model-provider-setup",
        cfg!(feature = "model-provider-setup"),
    ),
    ("scheduling", cfg!(feature = "scheduling")),
];

/// The optional Cargo features this binary was compiled with, in table order.
pub fn compiled_features() -> Vec<String> {
    COMPILED_FEATURES
        .iter()
        .filter(|(_, compiled)| *compiled)
        .map(|(name, _)| (*name).to_owned())
        .collect()
}

pub fn load_node_config_two_phase(
    config: &Config,
    provider_environment: &ryeos_node::provider_env::StartupProviderEnvironment,
) -> Result<(
    Arc<Engine>,
    Arc<NodeConfigSnapshot>,
    Arc<NodePolicySnapshot>,
    Arc<ryeos_engine::isolation::IsolationRuntime>,
)> {
    // Isolation pins the callback-only socket: a sandboxed tool is shown that
    // endpoint and never the operator control socket.
    load_node_config_two_phase_with_socket(
        config,
        Some(&config.runtime_uds_path()),
        None,
        provider_environment,
    )
    .map(|(engine, snapshot, policy, isolation, _report)| (engine, snapshot, policy, isolation))
}

/// Running-daemon bootstrap with one already selected protected host runtime.
/// Native service and external-supervisor transports converge here; this layer
/// never discovers a lifecycle provider or decodes an OS backend.
pub fn load_node_config_two_phase_with_host_runtime(
    config: &Config,
    host_runtime: Option<ryeos_node::host_runtime::SelectedHostRuntime<'_>>,
    provider_environment: &ryeos_node::provider_env::StartupProviderEnvironment,
) -> Result<(
    Arc<Engine>,
    Arc<NodeConfigSnapshot>,
    Arc<NodePolicySnapshot>,
    Arc<ryeos_engine::isolation::IsolationRuntime>,
)> {
    // Isolation pins the callback-only socket: a sandboxed tool is shown that
    // endpoint and never the operator control socket.
    load_node_config_two_phase_with_socket(
        config,
        Some(&config.runtime_uds_path()),
        host_runtime,
        provider_environment,
    )
    .map(|(engine, snapshot, policy, isolation, _report)| (engine, snapshot, policy, isolation))
}

/// Standalone service execution has no daemon callback listener to capture.
/// Its isolation snapshot must therefore omit callback-socket authority rather
/// than attempting to pin the configured-but-unbound daemon socket path.
/// It also does not own the supervised process-scope provider. Definition
/// admission retains enforced isolation without claiming those capabilities;
/// persistent worker execution belongs to the normal daemon bootstrap.
///
/// The capability report it admitted the service on is returned with the
/// rest: the floor was met on the planned residency, and the native host
/// the service issues must meet it again on the residency it establishes.
pub fn load_node_config_two_phase_standalone(
    config: &Config,
    provider_environment: &ryeos_node::provider_env::StartupProviderEnvironment,
) -> Result<(
    Arc<Engine>,
    Arc<NodeConfigSnapshot>,
    Arc<NodePolicySnapshot>,
    Arc<ryeos_engine::isolation::IsolationRuntime>,
    ryeos_node::capability_report::NodeCapabilityReport,
)> {
    load_node_config_two_phase_with_socket(config, None, None, provider_environment)
}

fn load_node_config_two_phase_with_socket(
    config: &Config,
    daemon_socket: Option<&Path>,
    host_runtime: Option<ryeos_node::host_runtime::SelectedHostRuntime<'_>>,
    provider_environment: &ryeos_node::provider_env::StartupProviderEnvironment,
) -> Result<(
    Arc<Engine>,
    Arc<NodeConfigSnapshot>,
    Arc<NodePolicySnapshot>,
    Arc<ryeos_engine::isolation::IsolationRuntime>,
    ryeos_node::capability_report::NodeCapabilityReport,
)> {
    let app_root = &config.app_root;

    // Freeze the installed namespace from the first signed registration read
    // through backend capture, registry construction, and the full phase-two
    // snapshot. Mutation paths take this same node-wide lock before planning
    // or activation, so one daemon generation cannot mix bundle generations.
    let _bundle_generation_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire_for_startup(app_root)
            .context("acquire bundle-generation lock for node bootstrap")?;

    // ── Phase 1: bootstrap trust store + bundle section ──
    // The node signer registry; the node key is its implicit root so
    // daemon-written items verify.
    let bootstrap_trust_store = TrustStore::load_node_registry(app_root)
        .map_err(|e| anyhow::anyhow!("failed to load node signer registry ({}): {e}", e.code()))?;

    let bootstrap_loader = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root,
        trust_store: &bootstrap_trust_store,
    };

    let (bundle_records, skipped_lane_bundles) = bootstrap_loader
        .load_bundle_section_reporting_skipped()
        .context("Phase 1: failed to load bundle section from node config")?;

    let generation = Arc::new(
        ryeos_node_runtime::engine_init::VerifiedBundleGeneration::capture(
            bundle_records,
            &bootstrap_trust_store,
        )
        .context("Phase 1: capture verified bundle generation")?,
    );

    // Signed registration syntax alone is not enough to boot safely. Require
    // every installed manifest and the complete dependency/provider graph to
    // validate before any registry is constructed from these roots.
    generation
        .checked(&bootstrap_trust_store, || {
            ryeos_node_runtime::engine_init::validate_installed_bundle_plan(
                app_root,
                &generation,
                &skipped_lane_bundles,
                &bootstrap_trust_store,
            )
        })
        .context("Phase 1: installed bundle graph admission failed")?;

    let effective_bundle_roots = generation.roots();

    // Load one exact complete node-signed policy generation before composing
    // any runtime authority. The same generation is passed to the generic
    // full-section compiler below; isolation is never reopened from a second
    // raw path.
    let config_table = NodeConfigTable::new();
    let policy_table = NodePolicyTable::new();
    let policy_generation = ryeos_node_runtime::node_policy::generation::load_policy_generation(
        app_root,
        &bootstrap_trust_store,
        &policy_table,
    )
    .context("Phase 1: load exact node policy generation")?;
    // The provider environment was taken before the async runtime existed,
    // under the generation then on disk. Composing under any other
    // generation would deliver names this policy does not declare.
    provider_environment
        .require_generation(app_root, policy_generation.digest())
        .context("Phase 1: bind the startup provider environment to the loaded policy")?;
    let node_identity = NodeIdentity::load(&config.node_signing_key_path)?;
    let node_policy = Arc::new(
        ryeos_node_runtime::node_policy::compile_generation(
            app_root,
            &policy_table,
            &policy_generation,
            node_identity.fingerprint(),
        )?
        .with_authorized_keys_dir(config.authorized_keys_dir.clone()),
    );
    let command_registration = node_policy.require::<
        ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority,
    >()?;
    let full_loader = ryeos_app::node_config::loader::NodeConfigLoader {
        app_root,
        trust_store: &bootstrap_trust_store,
    };
    let snapshot = Arc::new(generation.checked(&bootstrap_trust_store, || {
        full_loader
            .load_full(
                &config_table,
                generation.records(),
                command_registration,
                &policy_table,
            )
            .context("Phase 2: failed to load full node config")
    })?);

    let (isolation_backend, verified_backend_capture) = generation
        .checked(&bootstrap_trust_store, || {
            if daemon_socket.is_some() {
                ryeos_node_runtime::engine_init::resolve_isolation_backend_with_verified_captures(
                    &generation,
                    &bootstrap_trust_store,
                    node_policy.require::<ryeos_engine::isolation::IsolationPolicy>()?,
                )
            } else {
                ryeos_node_runtime::engine_init::resolve_isolation_backend(
                    &generation,
                    &bootstrap_trust_store,
                    node_policy.require::<ryeos_engine::isolation::IsolationPolicy>()?,
                )
                .map(|backend| (backend, None))
            }
        })
        .context("Phase 1: resolve selected isolation backend")?;
    // A stopped-node snapshot validates the signed contract only. It must not
    // open a native controller or inspect host delegation. The running daemon
    // alone receives the opaque provider after the association has bound both
    // the exact app root and loaded node identity.
    let process_scope_provider = if daemon_socket.is_some()
        && matches!(
            node_policy
                .require::<ryeos_engine::isolation::IsolationPolicy>()?
                .process_scopes,
            ryeos_engine::isolation::IsolationProcessScopePolicy::Required { .. }
        ) {
        match host_runtime {
            Some(runtime) => {
                runtime
                    .binding
                    .verify_loaded_node_identity(&node_identity)?;
                Some(runtime.binding.open_process_scope_provider()?)
            }
            // Without a host runtime no scope capability qualifies. Policy
            // validation guarantees required scopes name termination:scope
            // and recovery:scope in the capability floor, so the floor match
            // below refuses this start, records why, and names what the host
            // can prove instead.
            None => None,
        }
    } else {
        None
    };
    let process_scope_authority_digest = host_runtime
        .map(|runtime| runtime.binding.identity_digest())
        .transpose()
        .context("Phase 1: identify protected host-runtime authority")?;
    // The binding names the envelope and the reserve; the engine applies the
    // per-job ceiling only once the delegation shows that envelope in force.
    let job_memory_budget = host_runtime.and_then(|runtime| {
        runtime.binding.job_memory_ceiling().map(|ceiling_bytes| {
            ryeos_engine::isolation::JobMemoryBudget {
                envelope: runtime.binding.node_resources,
                ceiling_bytes,
            }
        })
    });
    let isolation = match daemon_socket {
        Some(daemon_socket) => {
            ryeos_engine::isolation::IsolationRuntime::resolve_compiled_policy_for_daemon(
                app_root,
                daemon_socket,
                Some(&config.uds_path),
                node_policy
                    .require::<ryeos_engine::isolation::IsolationPolicy>()?
                    .clone(),
                ryeos_node_runtime::node_policy::generation::policy_directory(app_root)
                    .join("isolation.yaml"),
                // The isolation policy's own digest: a retained realization
                // stays valid across edits to other policy sections.
                format!(
                    "sha256:{}",
                    node_policy.section_digest::<ryeos_engine::isolation::IsolationPolicy>()?
                ),
                isolation_backend,
                process_scope_provider,
                process_scope_authority_digest,
                job_memory_budget,
            )
        }
        // A stopped-node service owns its state operation, not the supervised
        // worker controller. Preserve signed isolation/adapter checks without
        // opening that controller's process scopes. Scope-requiring execution
        // cannot be admitted from this snapshot; daemon startup above owns it.
        None => ryeos_engine::isolation::IsolationRuntime::resolve_compiled_policy_for_definition_validation(
            app_root,
            node_policy
                .require::<ryeos_engine::isolation::IsolationPolicy>()?
                .clone(),
            ryeos_node_runtime::node_policy::generation::policy_directory(app_root).join("isolation.yaml"),
            format!(
                "sha256:{}",
                node_policy.section_digest::<ryeos_engine::isolation::IsolationPolicy>()?
            ),
            isolation_backend,
        ),
    }
    .context("Phase 1: load node isolation policy")?;
    // Same actual runtime/backend and checked node-generation captures.
    // Retention alone grants no native launch or settlement evidence.
    let isolation = match verified_backend_capture {
        Some(capture) => isolation
            .retain_verified_backend_capture(capture)
            .context("Phase 1: retain actual isolation executable captures")?,
        None => isolation,
    };
    let isolation = Arc::new(ryeos_node_runtime::engine_init::retain_daemon_generation(
        isolation,
        app_root.to_path_buf(),
        Arc::clone(&generation),
        bootstrap_trust_store.clone(),
    ));

    // Signed inits trusted to exit with their only child, admitted before
    // the host is observed below and before any lifetime witness is recorded,
    // so both judge the node's enclosure by the same policy.
    lillux::process_control::admit_enclosure_inits(&isolation.inspection().enclosure_inits)
        .map_err(anyhow::Error::msg)
        .context("Phase 1: admit trusted enclosure inits")?;

    // Every node process records what it contains and what its host proves,
    // then admits itself only if the signed policy's capability floor is met.
    // This precedes the engine and every native reservation, so a refusal
    // spends no incarnation. Every per-scope proof is attributed to the host
    // runtime's transport, which cannot change within one incarnation, so a
    // floor that constrains providers is decided here once.
    let daemon_digest = lillux::current_executable_digest()
        .map_err(anyhow::Error::msg)
        .context("Phase 1: measure the running daemon executable")?;
    // Only the running daemon serves the TCP listener; it is bound before
    // this point, so the configured address is the bound one.
    let listeners = match daemon_socket {
        Some(_) => vec![config.bind.to_string()],
        None => Vec::new(),
    };
    // Every import root node policy declares for use in place is measured
    // again at every start, never trusted from an earlier boot: the store
    // resolves reference objects through what this measurement found.
    let (in_place_roots, in_place_reports) =
        ryeos_node_runtime::in_place_roots::InPlaceRoots::measure(
            node_policy
                .require::<ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportPolicyRecord>()?,
        );
    for (name, root) in &in_place_reports {
        match &root.refusal {
            Some(refusal) => tracing::warn!(
                root = %name,
                %refusal,
                "in-place import root is not usable; objects held there are refused by name until they are imported again"
            ),
            None => tracing::info!(
                root = %name,
                basis = ?root.proof.as_ref().map(|proof| proof.basis.as_str()),
                "in-place import root is proven immutable"
            ),
        }
    }
    ryeos_state::install_reference_roots(Arc::new(in_place_roots));
    let report = ryeos_node::capability_report::NodeCapabilityReport::assemble(
        ryeos_node::capability_report::ReportInputs {
            in_place_roots: in_place_reports,
            app_root,
            node_fingerprint: node_identity.fingerprint(),
            daemon_digest: format!("sha256:{daemon_digest}"),
            bundles: generation
                .records()
                .iter()
                .map(|record| record.name.clone())
                .collect(),
            compiled_features: compiled_features(),
            listeners,
            policy_generation: ryeos_node::capability_report::report_policy_generation(
                node_policy.generation_digest(),
            ),
            isolation: isolation.inspection(),
            host_runtime_provider: host_runtime.map(|runtime| runtime.provider),
            provider_environment: provider_environment.environment().as_ref(),
            publications: ryeos_node::capability_report::PublicationsReport::observe(
                app_root,
                &node_identity.signing_key().verifying_key(),
                node_policy
                    .require::<ryeos_node_runtime::node_policy::sections::publication::PublicationPolicy>()?
                    .daily_bytes,
                lillux::time::unix_secs_now(),
            ),
        },
    )
    .context("Phase 1: assemble node capability report")?;
    if daemon_socket.is_none() {
        // A standalone or stopped-node service opens no process scopes and
        // admits no scoped job, so the per-scope names of the floor describe
        // nothing it does and are not checked here; every host-level name
        // is. The recorded report stays the running daemon's, so it is not
        // overwritten from this process. This check is on the planned
        // residency; the service checks again on the one its native host
        // establishes.
        report
            .require_floor_without_scopes()
            .context("Phase 1: node capability floor for a service without process scopes")?;
    } else {
        // The daemon's report is written either way so the doctor can show
        // the reason.
        let floor_result = report.require_floor();
        let signed = report
            .clone()
            .sign(node_identity.signing_key())
            .context("Phase 1: sign node capability report")?;
        let path = signed
            .write(app_root)
            .context("Phase 1: record node capability report")?;
        tracing::info!(
            report = %path.display(),
            digest = %signed.digest,
            provided = ?signed.report.provided.keys().collect::<Vec<_>>(),
            missing = ?signed.report.missing.keys().collect::<Vec<_>>(),
            floor_met_by = ?signed.report.floor.met_by,
            residency_basis = ?signed.report.host.residency.as_ref().and_then(|proof| proof.capability_name()),
            residency = ?signed.report.host.residency,
            "node capability report recorded"
        );
        floor_result?;
    }

    tracing::info!(
        app_root = %app_root.display(),
        bundle_count = effective_bundle_roots.len(),
        trust_signers = bootstrap_trust_store.len(),
        "Phase 1: effective bundle roots determined"
    );

    // ── Build engine ──
    let (engine, isolation) = crate::engine_init::build_engine(
        config,
        &generation,
        isolation,
        &bootstrap_trust_store,
        node_policy
            .require::<ryeos_node_runtime::node_policy::sections::execution::NodeExecutionAdmissionPolicy>(
            )?,
    )?;
    let engine = Arc::new(engine);

    tracing::info!(
        bundle_count = snapshot.bundles.len(),
        route_count = snapshot.routes.len(),
        "Phase 2: node config loaded"
    );

    Ok((engine, snapshot, node_policy, isolation, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_optional_cargo_feature_is_reported_when_compiled() {
        let manifest: toml::Value = toml::from_str(include_str!("../Cargo.toml")).unwrap();
        let declared: std::collections::BTreeSet<&str> = manifest["features"]
            .as_table()
            .unwrap()
            .keys()
            .map(String::as_str)
            .filter(|name| *name != "default")
            .collect();
        let reported: std::collections::BTreeSet<&str> =
            COMPILED_FEATURES.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            reported, declared,
            "the report table must list every daemon feature"
        );
        assert_eq!(
            compiled_features().contains(&"scheduling".to_owned()),
            cfg!(feature = "scheduling")
        );
    }

    #[test]
    fn start_refuses_a_link_file_or_a_withdrawal_alone_and_passes_an_empty_directory() {
        let root = tempfile::tempdir().unwrap();
        refuse_retired_key_links(root.path()).unwrap();
        let dir = ryeos_engine::trust::retired_key_links_dir(root.path());
        std::fs::create_dir_all(dir.join("revoked")).unwrap();
        refuse_retired_key_links(root.path()).unwrap();

        std::fs::write(
            dir.join("revoked/bb.json"),
            "{\"link_id\":\"bb\",\"revoked_at\":\"2026-02-01T00:00:00Z\"}",
        )
        .unwrap();
        let refusal = refuse_retired_key_links(root.path())
            .unwrap_err()
            .to_string();
        assert!(refusal.starts_with("key_links_retired: "), "{refusal}");
        assert!(refusal.contains("withdrawal of link bb"), "{refusal}");

        std::fs::write(
            dir.join("aa.json"),
            "{\"link\":{\"body\":{\"key\":\"fp:11\",\"principal\":\"pid:v1:22\",\
             \"not_after\":\"2027-01-01T00:00:00Z\"}}}",
        )
        .unwrap();
        let refusal = refuse_retired_key_links(root.path())
            .unwrap_err()
            .to_string();
        assert!(
            refusal.contains("key fp:11 joined to pid:v1:22, until 2027-01-01T00:00:00Z"),
            "{refusal}"
        );
        assert!(refusal.contains("ryeos trust principal pin"), "{refusal}");
    }

    #[test]
    fn the_daemon_digest_is_stable_for_one_executable() {
        let first = lillux::current_executable_digest().unwrap();
        assert_eq!(first.len(), 64, "{first}");
        assert_eq!(lillux::current_executable_digest().unwrap(), first);
    }
}

#[cfg(test)]
mod runtime_socket_pin_tests {
    /// Isolation must pin the callback-only socket for both daemon snapshot
    /// constructors and withhold the control socket; the full snapshot cannot
    /// be built without a node, so the choice is pinned at its source. The
    /// patterns are assembled so this test does not match itself.
    #[test]
    fn bootstrap_pins_the_runtime_socket_and_withholds_the_control_socket() {
        let source: String = include_str!("bootstrap.rs")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let pinned = format!("Some(&config.{}()),", "runtime_uds_path");
        assert_eq!(source.matches(&pinned).count(), 2);
        let control = format!("Some(&config.{}),", "uds_path");
        // The control path appears once: as the socket withheld from mounts.
        assert_eq!(source.matches(&control).count(), 1);
        let withheld = format!("daemon_socket,{control}node_policy");
        assert!(source.contains(&withheld));
    }
}

#[cfg(test)]
mod node_identity_start_tests {
    use super::*;
    use ryeos_node_runtime::identity::{
        NODE_IDENTITY_MISMATCH, NodeIdentityRefusal, node_fingerprint_for_trust,
    };

    fn config_for(root: &Path) -> Config {
        Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            db_path: root.join("runtime.sqlite3"),
            uds_path: root.join("test.sock"),
            app_root: root.to_path_buf(),
            node_signing_key_path: ryeos_engine::roots::RuntimeRoot::new(root.to_path_buf())
                .node_signing_key_path(),
            authorized_keys_dir: root.join("auth"),
        }
    }

    /// A node root with an openable key file and, unless `public` is false,
    /// its self-signed public identity.
    fn node(public: bool) -> (tempfile::TempDir, Config, NodeIdentity) {
        let root = tempfile::tempdir().unwrap();
        let config = config_for(root.path());
        fs::create_dir_all(config.node_signing_key_path.parent().unwrap()).unwrap();
        let identity = NodeIdentity::create(&config.node_signing_key_path).unwrap();
        if public {
            identity
                .write_public_identity(&ryeos_engine::trust::node_public_identity_path(root.path()))
                .unwrap();
        }
        (root, config, identity)
    }

    fn swap_header(config: &Config, other: &lillux::crypto::SigningKey) {
        use base64::Engine as _;
        let mut document: serde_json::Value =
            serde_json::from_slice(&fs::read(&config.node_signing_key_path).unwrap()).unwrap();
        document["public"] = serde_json::Value::String(format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(other.verifying_key().as_bytes())
        ));
        fs::write(
            &config.node_signing_key_path,
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
    }

    fn swap_public_identity(root: &Path, other: &lillux::crypto::SigningKey) {
        NodeIdentity::from_signing_key(other.clone())
            .unwrap()
            .write_public_identity(&ryeos_engine::trust::node_public_identity_path(root))
            .unwrap();
    }

    fn code(error: &anyhow::Error) -> Option<&'static str> {
        NodeIdentityRefusal::find(error).map(NodeIdentityRefusal::code)
    }

    #[test]
    fn an_untampered_node_starts_and_decides_trust_with_the_opened_key() {
        let (root, config, identity) = node(true);
        let opened = establish_node_identity(&config).unwrap().unwrap();
        assert_eq!(opened.fingerprint(), identity.fingerprint());
        assert_eq!(
            node_fingerprint_for_trust(root.path()).unwrap(),
            identity.fingerprint()
        );
    }

    #[test]
    fn an_absent_public_identity_is_written_from_the_opened_key() {
        let (root, config, identity) = node(false);
        establish_node_identity(&config).unwrap().unwrap();
        assert!(ryeos_engine::trust::node_public_identity_path(root.path()).is_file());
        assert_eq!(
            node_fingerprint_for_trust(root.path()).unwrap(),
            identity.fingerprint()
        );
    }

    #[test]
    fn a_node_with_no_key_file_is_left_to_the_init_checks() {
        let root = tempfile::tempdir().unwrap();
        assert!(
            establish_node_identity(&config_for(root.path()))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_public_identity_for_another_key_refuses_the_start_typed() {
        let (root, config, _identity) = node(true);
        swap_public_identity(
            root.path(),
            &lillux::crypto::SigningKey::from_bytes(&[51u8; 32]),
        );
        let refused = establish_node_identity(&config).unwrap_err();
        assert_eq!(code(&refused), Some(NODE_IDENTITY_MISMATCH), "{refused:#}");
    }

    #[test]
    fn a_header_only_swap_refuses_the_start() {
        let (root, config, _identity) = node(true);
        swap_header(
            &config,
            &lillux::crypto::SigningKey::from_bytes(&[52u8; 32]),
        );
        // The header is bound into the sealed key file, so the key no longer
        // opens; either way the start is refused and nothing is established.
        establish_node_identity(&config).unwrap_err();
        let unopened = node_fingerprint_for_trust(root.path()).unwrap_err();
        assert_eq!(
            code(&unopened),
            Some(NODE_IDENTITY_MISMATCH),
            "{unopened:#}"
        );
    }

    #[test]
    fn a_header_and_public_identity_swap_agrees_unopened_but_refuses_the_start() {
        let (root, config, _identity) = node(true);
        let other = lillux::crypto::SigningKey::from_bytes(&[53u8; 32]);
        swap_header(&config, &other);
        swap_public_identity(root.path(), &other);
        establish_node_identity(&config).unwrap_err();
        // Nothing was established: the grant-nothing read sees two agreeing
        // sources, which is all a stopped-node check can see.
        assert_eq!(
            node_fingerprint_for_trust(root.path()).unwrap(),
            lillux::crypto::fingerprint(&other.verifying_key())
        );
    }
}
