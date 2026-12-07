use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use lillux::crypto::platform_unlock::PlatformUnlockSource;
#[cfg(feature = "model-provider-setup")]
use ryeos_directive_definition::{ProviderSetupModelProjection, ProviderSetupProjection};
use ryeos_node::platform_unlock::SourceKind;
use ryeos_node::{
    InitOperatorCeremony, InitOperatorProfile, InitOptions, InitPhase, InitProgress, InitReport,
};
#[cfg(feature = "model-provider-setup")]
use ryeos_node::{
    LifecycleController, LocalLifecycleEnv, ManagedTierRoute, PersistModelRouteOptions,
};
use zeroize::{Zeroize, Zeroizing};

use super::interaction::{
    Event, EventReader, Frame, InputAction, Key, Pager, SecretInput, TerminalGuard, TextInput,
};
#[cfg(feature = "model-provider-setup")]
use super::interaction::{ListItem, ListState};
use super::onboarding_journal::{Journal, Phase};
use super::onboarding_spec::{self, ArtVariant, PageSpec, TitleStyle};
use super::{Console, Row, StatusBanner, TerminalCapabilities, Tone, brand, theme};

const EVENT_TICK: Duration = Duration::from_millis(100);
/// Keys that reach the completion card within this long of its first draw were
/// typed for an earlier screen (a held or repeated Enter or Escape, or a
/// terminal's reply): the card ignores them, so it cannot be dismissed before
/// the person has seen it.
const CARD_SETTLE: Duration = Duration::from_millis(400);
const MINIMUM_WIDTH: u16 = 40;
const MINIMUM_HEIGHT: u16 = 12;

pub(crate) struct OnboardingOptions {
    pub init: InitOptions,
    /// Why no default bundle source resolved; `init.source_dir` is then
    /// empty and nothing may initialise from it.
    pub source_unresolved: Option<anyhow::Error>,
    /// The platform unlock source the person named with flags, with its kind;
    /// without one the flow offers to create a file.
    pub platform_unlock: Option<(PlatformUnlockSource, SourceKind)>,
    /// An operator key the person supplied with `--operator-key`. The flow
    /// then asks no entropy contribution (the key is not generated) and seals
    /// the key under the key password it asks for.
    pub supplied_key: Option<ryeos_node::SuppliedOperatorKey>,
    /// A node key password read from `--node-key-password-file`. With one,
    /// the flow does not offer to type one; without one it offers, and only
    /// an explicit yes asks for it.
    pub node_key_password: Option<Zeroizing<Vec<u8>>>,
}

/// Where the offered platform unlock file goes by default: under the user's
/// config directory, never under the node's app root.
pub(crate) fn default_platform_unlock_path() -> Result<PathBuf> {
    dirs::config_dir()
        .map(|dir| dir.join("ryeos").join("platform-unlock"))
        .context("could not determine the user config directory")
}

pub(crate) fn supported_geometry() -> bool {
    crossterm::terminal::size()
        .map(|(width, height)| width >= MINIMUM_WIDTH && height >= MINIMUM_HEIGHT)
        .unwrap_or(false)
}

pub(crate) async fn run(console: &Console, mut options: OnboardingOptions) -> Result<()> {
    let spec = onboarding_spec::load()?;
    let mut journal = Journal::load(&options.init.app_root)?;
    let reconciliation = journal.reconcile(&options.init.app_root)?;
    let already_initialized = journal.contains(Phase::CoreInitialized);
    if !already_initialized && let Some(error) = options.source_unresolved {
        return Err(error);
    }
    let mut ui = FlowUi::enter(console)?;

    if !already_initialized {
        let welcome = page(&spec.pages, "welcome")?;
        if !ui
            .document(welcome, Some(&options.init), &reconciliation)
            .await?
        {
            return cancelled(ui, console, &journal, "No state was changed.");
        }
        journal.mark(Phase::WelcomeSeen);
        journal.save(&options.init.app_root)?;
        let identities = page(&spec.pages, "identity-explainer")?;
        if !ui.document(identities, Some(&options.init), &[]).await? {
            return cancelled(
                ui,
                console,
                &journal,
                "The welcome was acknowledged; no identity or node state was created.",
            );
        }
        // Every key init creates but the operator's is sealed under a platform
        // unlock source: the one named with flags, or one the person agrees to
        // have created. Declining refuses, with nothing written.
        let (source, kind, created_source) = obtain_platform_unlock(
            &mut ui,
            &options.init.app_root,
            options.platform_unlock.clone(),
        )
        .await?;
        let supplied_key = options.supplied_key.take();
        let profile = collect_operator_profile(&mut ui, supplied_key.is_none()).await?;
        let Some(profile) = profile else {
            return cancelled(
                ui,
                console,
                &journal,
                "No identity or node state was created.",
            );
        };
        // A person's unlock for the node's daemon keys is opt-in: the file
        // given with the flag, or an explicit offer, never a default.
        let node_key_password = match options.node_key_password.take() {
            Some(password) => {
                ryeos_node::init::check_node_key_password(
                    &password,
                    Some(profile.key_password.as_bytes()),
                )?;
                Some(password)
            }
            None => match offer_node_key_password(&mut ui, &profile.key_password).await? {
                Some(choice) => choice,
                None => {
                    return cancelled(
                        ui,
                        console,
                        &journal,
                        "No identity or node state was created.",
                    );
                }
            },
        };
        let sealed_with_password = node_key_password.is_some();
        // A source this init created is removed again on every way out before
        // here (a refusal, a cancel, a failed initialization); once the
        // initialization returns, the node's keys may be sealed under it and
        // it stays.
        let report = run_core_initialization(
            &mut ui,
            &options.init,
            profile,
            supplied_key,
            node_key_password,
        )
        .await?;
        if let Some(created_source) = created_source {
            created_source.keep();
        }
        let Some(report) = report else {
            journal.reconcile(&options.init.app_root)?;
            journal.save(&options.init.app_root)?;
            return cancelled(
                ui,
                console,
                &journal,
                "Initialization stopped at a safe phase boundary. Re-run `ryeos init` to resume; existing fingerprints will be preserved.",
            );
        };
        // `ryeos start` finds the source by this record: the path and kind,
        // never the secret.
        ryeos_node::platform_unlock::record_source(&options.init.app_root, &source, kind)?;
        if sealed_with_password {
            ui.message(
                "Node key password",
                &format!(
                    "Sealed: {}",
                    report
                        .node_key_password
                        .as_deref()
                        .unwrap_or(ryeos_node::init::NODE_KEY_PASSWORD_NOTICE)
                ),
            )
            .await?;
        }
        apply_init_report(&mut journal, &report);
        journal.save(&options.init.app_root)?;
    }

    if !ui.identity_reveal(&journal).await? {
        return cancelled(
            ui,
            console,
            &journal,
            "Core initialization is preserved; optional provider setup was not changed.",
        );
    }
    #[cfg(feature = "model-provider-setup")]
    let setup = configure_provider(&mut ui, &options.init.app_root, &mut journal).await?;
    journal.mark(Phase::Complete);
    journal.save(&options.init.app_root)?;
    #[cfg(feature = "model-provider-setup")]
    let open_tui = ui.completion(&journal, setup.as_ref()).await?;
    #[cfg(not(feature = "model-provider-setup"))]
    let open_tui = ui.completion(&journal).await?;
    ui.finish()?;
    #[cfg(feature = "model-provider-setup")]
    render_completion(console, &journal, setup.as_ref())?;
    #[cfg(not(feature = "model-provider-setup"))]
    render_completion(console, &journal)?;
    if open_tui {
        let ryeos = std::env::current_exe().context("locate ryeos executable")?;
        let cmd = ryeos
            .to_str()
            .with_context(|| {
                format!(
                    "the ryeos executable path is not UTF-8: {}",
                    ryeos.display()
                )
            })?
            .to_owned();
        let app_root = options
            .init
            .app_root
            .to_str()
            .with_context(|| {
                format!(
                    "the app root is not UTF-8: {}",
                    options.init.app_root.display()
                )
            })?
            .to_owned();
        // The terminal interface gets this process's environment, as a child
        // would by default, plus the app root it opens. It runs in this
        // session so it keeps the terminal.
        let mut envs: Vec<(String, String)> = std::env::vars_os()
            .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
            .filter(|(key, _)| key != "RYEOS_APP_ROOT")
            .collect();
        envs.push(("RYEOS_APP_ROOT".to_owned(), app_root));
        let status = lillux::run_in_caller_session(lillux::SubprocessRequest {
            cmd,
            argv0: None,
            args: vec!["tui".to_owned()],
            cwd: None,
            envs,
            stdin_data: None,
            timeout: 0.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        })
        .context("launch ryeos tui")?;
        if !status.success() {
            bail!("ryeos tui exited with {status}");
        }
    }
    Ok(())
}

#[cfg(feature = "model-provider-setup")]
pub(crate) async fn run_setup(console: &Console, app_root: PathBuf) -> Result<()> {
    let mut journal = Journal::load(&app_root)?;
    journal.reconcile(&app_root)?;
    if !journal.contains(Phase::CoreInitialized) {
        bail!(
            "ryeos initialization has no valid signed completion record\nRun: ryeos init --non-interactive"
        );
    }
    journal.save(&app_root)?;
    let mut ui = FlowUi::enter(console)?;
    let setup = configure_provider(&mut ui, &app_root, &mut journal).await?;
    ui.finish()?;
    if let Some(setup) = setup {
        let mut status = StatusBanner::new(Tone::Good, "SETUP COMPLETE");
        status.rows.push(Row::key_value("provider", setup.provider));
        status.rows.push(Row::key_value(
            "model",
            setup.model.unwrap_or_else(|| "not selected".to_string()),
        ));
        console.success(&status)?;
    } else {
        console.text("setup skipped; run `ryeos setup` whenever you are ready")?;
    }
    Ok(())
}

fn page<'a>(pages: &'a [PageSpec], id: &str) -> Result<&'a PageSpec> {
    pages
        .iter()
        .find(|page| page.id == id)
        .ok_or_else(|| anyhow!("embedded onboarding spec is missing page '{id}'"))
}

struct OperatorProfileInput {
    profile: InitOperatorProfile,
    contribution: Option<Zeroizing<Vec<u8>>>,
    /// The password every key this init generates is sealed under.
    key_password: Zeroizing<String>,
}

#[derive(Debug, thiserror::Error)]
#[error("interactive initialization cancelled at a safe phase boundary")]
struct InteractiveInitCancelled;

/// The platform unlock source for this init: the named one (checked and
/// installed), or one the person confirms creating at a path they confirm.
async fn obtain_platform_unlock(
    ui: &mut FlowUi,
    app_root: &Path,
    named: Option<(PlatformUnlockSource, SourceKind)>,
) -> Result<(
    PlatformUnlockSource,
    SourceKind,
    Option<ryeos_node::platform_unlock::CreatedSourceGuard>,
)> {
    if let Some((source, kind)) = named {
        ryeos_node::platform_unlock::install_init_source(app_root, &source)?;
        return Ok((source, kind, None));
    }
    let default = default_platform_unlock_path()?;
    let offer = format!(
        "ryeos seals the node's keys under a secret kept in a file. No platform unlock file was given. Create one at {}? It holds 32 random bytes (hex), is readable only by you, and is never inside the node's app root. Keep it: if it is lost the node's identity cannot be recovered, and a credential backup does not carry it.",
        default.display()
    );
    if !ui.confirm("Create a platform unlock file?", &offer).await? {
        return Err(ryeos_node::platform_unlock::declined_offer_refusal());
    }
    let Some(typed) = ui
        .text_field(
            "Platform unlock file path",
            "Press enter to use the default path, or type another absolute path outside the app root.",
            400,
        )
        .await?
    else {
        return Err(ryeos_node::platform_unlock::declined_offer_refusal());
    };
    let path = match nonempty(typed) {
        Some(text) => PathBuf::from(text),
        None => default,
    };
    let (source, guard) = ryeos_node::platform_unlock::create_offered_source(&path, app_root)?;
    ryeos_node::platform_unlock::install_init_source(app_root, &source)?;
    ui.confirm(
        "Keep the platform unlock file",
        &format!(
            "Created {} (platform_held, local file). Keep this file apart from the app root's backups: it is not backed up, and without it the node cannot start and its identity cannot be recovered.",
            path.display()
        ),
    )
    .await?;
    Ok((source, SourceKind::LocalFile, Some(guard)))
}

/// Offer a node key password: an explicit yes or no (no default), then the
/// password typed twice at the terminal, never read from standard input. It
/// must be at least 12 characters and differ from the operator key's
/// password; a refused one is asked again. `Some(None)` is a declined offer,
/// `None` a cancelled flow.
async fn offer_node_key_password(
    ui: &mut FlowUi,
    operator_password: &Zeroizing<String>,
) -> Result<Option<Option<Zeroizing<Vec<u8>>>>> {
    let offer = "Optionally, also seal the node's identity, authoring and vault keys under a \
         password of their own, beside the platform unlock file. The platform file still opens \
         them, so the node starts on its own; the password lets you unlock a node started \
         without that file (`ryeos node unlock`). It must have at least 12 characters and differ \
         from the operator key password. A node that loses both its platform unlock file and \
         this password cannot be recovered. Press y to set one or n to skip.";
    if !ui
        .explicit_choice("Seal the node's keys under a password too?", offer)
        .await?
    {
        return Ok(Some(None));
    }
    loop {
        let Some(mut first) = ui
            .secret_field(
                "Node key password",
                "Seals the node's identity, authoring and vault keys beside the platform unlock file. At least 12 characters; not the operator key password. It is never stored.",
                256,
                false,
            )
            .await?
        else {
            return Ok(None);
        };
        let first = first.take_secret();
        let Some(mut again) = ui
            .secret_field(
                "Repeat node key password",
                "Type the same node key password again to confirm it.",
                256,
                false,
            )
            .await?
        else {
            return Ok(None);
        };
        let again = again.take_secret();
        if *first != *again {
            ui.message(
                "Node key password",
                "The two entries differ; type the node key password again.",
            )
            .await?;
            continue;
        }
        match ryeos_node::init::check_node_key_password(
            first.as_bytes(),
            Some(operator_password.as_bytes()),
        ) {
            Ok(()) => return Ok(Some(Some(Zeroizing::new(first.as_bytes().to_vec())))),
            Err(error) => {
                ui.message("Node key password", &format!("{error:#}"))
                    .await?;
            }
        }
    }
}

async fn collect_operator_profile(
    ui: &mut FlowUi,
    ask_entropy: bool,
) -> Result<Option<OperatorProfileInput>> {
    let display_name = match ui
        .text_field(
            "Operator display name (optional)",
            "A local semantic label; the fingerprint remains your cryptographic identity.",
            80,
        )
        .await?
    {
        Some(value) => nonempty(value),
        None => return Ok(None),
    };
    let identity_statement = match ui
        .text_field(
            "Identity statement (optional)",
            "A short description of what this operator identity represents.",
            280,
        )
        .await?
    {
        Some(value) => nonempty(value),
        None => return Ok(None),
    };
    let contribution = if !ask_entropy {
        None
    } else {
        match ui
        .secret_field(
            "Optional entropy contribution",
            "Not a password or recovery phrase. It is mixed with 256 bits from the OS and never stored verbatim.",
            1024,
            true,
        )
        .await?
    {
        Some(mut value) if !value.is_empty() => {
            let text = value.take_secret();
            let bytes = Zeroizing::new(text.as_bytes().to_vec());
            drop(text);
            Some(bytes)
        }
        Some(_) => None,
        None => return Ok(None),
    }
    };
    let key_password = loop {
        let Some(mut first) = ui
            .secret_field(
                "Key password",
                "Seals the operator key, and only that key. The node starts without it; operator commands that sign need it. It is never stored.",
                256,
                false,
            )
            .await?
        else {
            return Ok(None);
        };
        let first = first.take_secret();
        let Some(mut again) = ui
            .secret_field(
                "Repeat key password",
                "Type the same key password again to confirm it.",
                256,
                false,
            )
            .await?
        else {
            return Ok(None);
        };
        let again = again.take_secret();
        if *first == *again {
            break first;
        }
    };
    if !ui
        .confirm(
            "Create operator and node identities?",
            "The selected app root will receive persistent cryptographic keys. Existing keys are never replaced.",
        )
        .await?
    {
        return Ok(None);
    }
    Ok(Some(OperatorProfileInput {
        profile: InitOperatorProfile {
            display_name,
            identity_statement,
        },
        contribution,
        key_password,
    }))
}

async fn run_core_initialization(
    ui: &mut FlowUi,
    options: &InitOptions,
    profile: OperatorProfileInput,
    supplied_key: Option<ryeos_node::SuppliedOperatorKey>,
    node_key_password: Option<Zeroizing<Vec<u8>>>,
) -> Result<Option<InitReport>> {
    let (send, mut receive) = tokio::sync::mpsc::unbounded_channel::<InitProgress>();
    let cancelled = Arc::new(AtomicBool::new(false));
    let worker_cancelled = Arc::clone(&cancelled);
    let options = InitOptions {
        app_root: options.app_root.clone(),
        bind: options.bind,
        uds_path: options.uds_path.clone(),
        source_dir: options.source_dir.clone(),
        trust_files: options.trust_files.clone(),
        node_profile: options.node_profile.clone(),
        host_class: options.host_class.clone(),
        substrate_identity: options.substrate_identity.clone(),
        replace_node_policy_generation: options.replace_node_policy_generation,
        policy_carry: Default::default(),
        replace_substrate_identity: options.replace_substrate_identity,
        confirm_substrate_identity_replacement: options.confirm_substrate_identity_replacement,
        invalidate_bindings: options.invalidate_bindings.clone(),
        skip_preflight: options.skip_preflight,
    };
    let ceremony = InitOperatorCeremony {
        profile: profile.profile,
        entropy_contribution: profile.contribution,
        operator_password: Some(Zeroizing::new(profile.key_password.as_bytes().to_vec())),
        node_key_password,
        supplied_key,
    };
    let mut task = tokio::task::spawn_blocking(move || {
        ryeos_node::run_init_with_operator_ceremony(&options, ceremony, |progress| {
            if worker_cancelled.load(Ordering::Acquire) {
                return Err(anyhow!(InteractiveInitCancelled));
            }
            let _ = send.send(progress.clone());
            Ok(())
        })
    });
    const STARTING: &str = "preparing initialization";
    let mut done: Vec<String> = Vec::new();
    let mut current = STARTING.to_string();
    let mut detail = None;
    let mut terminated = false;
    loop {
        ui.progress(
            "Initialize ryeos",
            &done,
            &current,
            detail.as_deref(),
            cancelled.load(Ordering::Acquire),
        )?;
        tokio::select! {
            result = &mut task => {
                return match result {
                    Ok(Ok(_report)) if terminated => Err(terminal_terminated()),
                    Ok(Ok(_report)) if cancelled.load(Ordering::Acquire) => Ok(None),
                    Ok(Ok(report)) => Ok(Some(report)),
                    Ok(Err(_error)) if terminated => Err(terminal_terminated()),
                    Ok(Err(error)) if error.downcast_ref::<InteractiveInitCancelled>().is_some() => Ok(None),
                    Ok(Err(error)) => Err(error).context("core initialization failed"),
                    Err(error) => Err(anyhow!("initialization task failed: {error}")),
                };
            }
            progress = receive.recv() => {
                if let Some(progress) = progress {
                    let label = init_phase_label(progress.phase);
                    if current != label && !cancelled.load(Ordering::Acquire) {
                        let finished = std::mem::replace(&mut current, label.to_string());
                        if finished != STARTING {
                            done.push(finished);
                        }
                    }
                    detail = progress.detail;
                }
            }
            event = ui.events.next() => {
                match event? {
                    Event::Key(key) if key.is_control('c') || key.key == Key::Escape => {
                        cancelled.store(true, Ordering::Release);
                        current = "cancelling at the next safe phase boundary".to_string();
                    }
                    Event::Terminate => {
                        terminated = true;
                        cancelled.store(true, Ordering::Release);
                        current = "terminating at the next safe phase boundary".to_string();
                    }
                    Event::Resize { width, height } => ui.resize(width, height),
                    _ => {}
                }
            }
        }
    }
}

fn init_phase_label(phase: InitPhase) -> &'static str {
    match phase {
        InitPhase::PreparingLayout => "preparing node layout",
        InitPhase::InitializingIdentity => "initializing operator and node identities",
        InitPhase::PinningTrust => "pinning publisher trust",
        InitPhase::DiscoveringBundles => "discovering bundle sources",
        InitPhase::VerifyingBundles => "verifying bundle signatures",
        InitPhase::InstallingBundles => "installing and checking signed bundles",
        InitPhase::InitializingVault => "initializing vault identity",
        InitPhase::Finalizing => "verifying initialized state",
    }
}

fn apply_init_report(journal: &mut Journal, report: &InitReport) {
    journal.operator_fingerprint = Some(report.user_key_fingerprint.clone());
    journal.node_fingerprint = Some(report.node_key_fingerprint.clone());
    journal.vault_fingerprint = Some(report.vault_pubkey_fingerprint.clone());
    journal.bundles_verified = Some(report.bundles_installed.len());
    journal.mark(Phase::OperatorCreated);
    journal.mark(Phase::CoreInitialized);
}

#[cfg(feature = "model-provider-setup")]
#[derive(Debug, Clone)]
struct SetupOutcome {
    provider: String,
    model: Option<String>,
    connected: bool,
}

#[cfg(feature = "model-provider-setup")]
async fn configure_provider(
    ui: &mut FlowUi,
    app_root: &Path,
    journal: &mut Journal,
) -> Result<Option<SetupOutcome>> {
    ui.progress("Provider setup", &[], "starting local node", None, false)?;
    let env = LocalLifecycleEnv::load(Some(app_root.to_path_buf()))?;
    let controller = LifecycleController::from_env(env);
    let Some(started) = ui.await_cancellable(controller.start()).await? else {
        return Ok(None);
    };
    started.context("start node for provider setup")?;
    journal.mark(Phase::NodeStarted);
    journal.save(app_root)?;

    ui.progress(
        "Provider setup",
        &[],
        "loading verified provider catalog",
        None,
        false,
    )?;
    let root = app_root.to_path_buf();
    let mut catalog_task =
        tokio::task::spawn_blocking(move || crate::setup::discover_verified_providers(&root));
    let Some(catalog_result) = ui.await_cancellable(&mut catalog_task).await? else {
        catalog_task.abort();
        return Ok(None);
    };
    let catalog =
        catalog_result.map_err(|error| anyhow!("provider discovery task failed: {error}"))??;
    if catalog.providers.is_empty() {
        let mut body = "Initialization is complete. Install a bundle that declares provider setup metadata, then run `ryeos setup`.".to_string();
        // A bundle may declare providers that all failed to verify.
        for line in catalog_problem_lines(&catalog.warnings, usize::from(ui.width)) {
            body.push('\n');
            body.push_str(line.trim_start());
        }
        ui.message("No verified setup providers", &body).await?;
        return Ok(None);
    }
    let Some(client_result) = ui
        .await_cancellable(crate::setup::LocalSetupClient::connect(app_root))
        .await?
    else {
        return Ok(None);
    };
    let client = client_result.context("connect setup client")?;
    let Some(keys_result) = ui.await_cancellable(client.vault_keys()).await? else {
        return Ok(None);
    };
    let mut configured_keys = keys_result.context("list configured credentials")?;

    'provider: loop {
        let Some(provider_index) = ui
            .provider_selector(&catalog.providers, &configured_keys, &catalog.warnings)
            .await?
        else {
            return Ok(None);
        };
        let provider = &catalog.providers[provider_index];
        journal.unmark(Phase::ProviderValidated);
        journal.unmark(Phase::ModelSelected);
        journal.model_name = None;
        journal.provider_id = Some(provider.provider_id.clone());
        journal.mark(Phase::ProviderSelected);
        journal.save(app_root)?;

        if let Some(credential) = &provider.credential {
            let configured = configured_keys
                .iter()
                .any(|key| key == &credential.secret_name);
            if configured
                && !ui
                    .confirm(
                        &format!("Replace {} credential?", provider.display_name),
                        "A credential already exists in the vault. Choose no to keep and validate it.",
                    )
                    .await?
            {
                journal.mark(Phase::CredentialStored);
            } else {
                let Some(mut secret) = ui
                    .secret_field(
                        &format!("{} {}", provider.display_name, credential.label),
                        provider
                            .help_url
                            .as_deref()
                            .unwrap_or("The value is sent only to the local node vault."),
                        16 * 1024,
                        false,
                    )
                    .await?
                else {
                    continue 'provider;
                };
                if secret.is_empty() {
                    ui.message("Credential required", "Enter a value or return to provider selection.")
                        .await?;
                    continue 'provider;
                }
                let value = secret.take_secret();
                client
                    .store_credential(&credential.secret_name, value.as_str())
                    .await
                    .context("store provider credential")?;
                drop(value);
                configured_keys.push(credential.secret_name.clone());
                configured_keys.sort();
                configured_keys.dedup();
                journal.mark(Phase::CredentialStored);
                journal.save(app_root)?;
            }
        }

        let model = ui.model_selector(provider).await?;
        if provider.validation.is_none() {
            let save_model = model.is_some()
                && ui
                    .confirm(
                        "Save this unvalidated model selection?",
                        "This provider does not declare a lightweight validation operation. The signed route can be saved, but connectivity has not been tested.",
                    )
                    .await?;
            if save_model {
                persist_model_selection(
                    ui,
                    app_root,
                    provider,
                    model.as_ref().expect("model present"),
                    journal,
                )
                .await?;
            }
            journal.unmark(Phase::ProviderValidated);
            journal.save(app_root)?;
            return Ok(Some(SetupOutcome {
                provider: provider.display_name.clone(),
                model: model.map(|model| model.display_name),
                connected: false,
            }));
        }

        loop {
            ui.progress(
                "Provider validation",
                &[],
                &format!("checking {}", provider.display_name),
                provider.validation.as_ref().map(|validation| {
                    if validation.may_incur_cost {
                        "declared probe may incur provider cost"
                    } else {
                        "provider-native metadata probe"
                    }
                }),
                false,
            )?;
            let Some(validation_result) = ui
                .await_cancellable(
                    client.validate_provider(
                        provider,
                        model.as_ref().map(|model| model.name.as_str()),
                    ),
                )
                .await?
            else {
                return Ok(None);
            };
            match validation_result {
                Ok(_) => {
                    let saved = match model.as_ref() {
                        Some(model) => {
                            persist_model_selection(ui, app_root, provider, model, journal).await?
                        }
                        None => false,
                    };
                    journal.mark(Phase::ProviderValidated);
                    journal.save(app_root)?;
                    return Ok(Some(SetupOutcome {
                        provider: provider.display_name.clone(),
                        model: model.filter(|_| saved).map(|model| model.display_name),
                        connected: true,
                    }));
                }
                Err(error) => match ui.validation_error(&error.to_string()).await? {
                    ValidationChoice::Retry => continue,
                    ValidationChoice::Credential => {
                        let Some(credential) = &provider.credential else {
                            continue;
                        };
                        let Some(mut secret) = ui
                            .secret_field(
                                &format!("Replace {} {}", provider.display_name, credential.label),
                                "The previous value is not shown.",
                                16 * 1024,
                                false,
                            )
                            .await?
                        else {
                            continue;
                        };
                        let value = secret.take_secret();
                        client
                            .store_credential(&credential.secret_name, value.as_str())
                            .await?;
                        drop(value);
                    }
                    ValidationChoice::Provider => continue 'provider,
                    ValidationChoice::Skip => {
                        let save_model = model.is_some()
                            && ui
                                .confirm(
                                    "Save this unvalidated model selection?",
                                    "Validation did not succeed. Save the signed default route anyway?",
                                )
                                .await?;
                        let saved = save_model
                            && persist_model_selection(
                                ui,
                                app_root,
                                provider,
                                model.as_ref().expect("model present"),
                                journal,
                            )
                            .await?;
                        journal.unmark(Phase::ProviderValidated);
                        journal.save(app_root)?;
                        return Ok(Some(SetupOutcome {
                            provider: provider.display_name.clone(),
                            model: model.filter(|_| saved).map(|model| model.display_name),
                            connected: false,
                        }));
                    }
                },
            }
        }
    }
}

#[cfg(feature = "model-provider-setup")]
async fn persist_model_selection(
    ui: &mut FlowUi,
    app_root: &Path,
    provider: &ProviderSetupProjection,
    model: &ProviderSetupModelProjection,
    journal: &mut Journal,
) -> Result<bool> {
    let root = app_root.to_path_buf();
    let mut verification_task =
        tokio::task::spawn_blocking(move || crate::setup::discover_verified_providers(&root));
    let Some(verified_result) = ui.await_cancellable(&mut verification_task).await? else {
        verification_task.abort();
        bail!("model route save cancelled");
    };
    let verified_catalog = verified_result
        .map_err(|error| anyhow!("provider re-verification task failed: {error}"))??;
    let verified_provider = verified_catalog
        .providers
        .iter()
        .find(|candidate| candidate.provider_id == provider.provider_id)
        .ok_or_else(|| anyhow!("selected provider is no longer present in the verified catalog"))?;
    let verified_model = verified_provider
        .models
        .iter()
        .find(|candidate| candidate.name == model.name)
        .ok_or_else(|| {
            anyhow!("selected model is no longer present in the verified provider definition")
        })?;
    let plan = crate::setup::build_setup_route_plan(
        verified_provider,
        verified_model,
        verified_catalog.routing.as_ref(),
        &verified_catalog.configs,
    )
    .map_err(|error| anyhow!(error))?;
    // Every tier and what a finite spend limit does on it is shown before
    // anything is saved; nothing is written unless the person confirms.
    let mut summary = crate::setup::setup_route_plan_lines(&plan);
    summary.push(String::new());
    summary.push("Save these signed routes?".to_string());
    if !ui
        .confirm("Model routes and spend limits", &summary.join("\n"))
        .await?
    {
        return Ok(false);
    }
    let route = PersistModelRouteOptions {
        app_root: app_root.to_path_buf(),
        provider_id: plan.provider_id.clone(),
        routes: plan
            .tiers
            .iter()
            .map(|tier| ManagedTierRoute {
                tier: tier.tier.clone(),
                model_name: tier.model.clone(),
                context_window: tier.context_window,
            })
            .collect(),
    };
    ui.progress(
        "Default model",
        &[],
        "saving signed operator route at a safe mutation boundary",
        None,
        false,
    )?;
    tokio::task::spawn_blocking(move || ryeos_node::persist_default_model_route(&route))
        .await
        .map_err(|error| anyhow!("model route task failed: {error}"))??;
    journal.model_name = Some(verified_model.name.clone());
    journal.mark(Phase::ModelSelected);
    journal.save(app_root)?;
    Ok(true)
}

#[cfg(feature = "model-provider-setup")]
enum ValidationChoice {
    Retry,
    Credential,
    Provider,
    Skip,
}

struct FlowUi {
    guard: TerminalGuard,
    frame: Frame<std::io::Stdout>,
    events: EventReader,
    capabilities: TerminalCapabilities,
    started: std::time::Instant,
    width: u16,
    height: u16,
}

impl FlowUi {
    fn enter(console: &Console) -> Result<Self> {
        let (width, height) = crossterm::terminal::size().unwrap_or((80, 24));
        let events = EventReader::new(EVENT_TICK)?;
        let guard = TerminalGuard::enter()?;
        Ok(Self {
            guard,
            frame: Frame::stdout(),
            events,
            capabilities: console.capabilities(),
            started: std::time::Instant::now(),
            width,
            height,
        })
    }

    fn resize(&mut self, width: u16, height: u16) {
        self.width = width;
        self.height = height;
    }

    #[cfg(feature = "model-provider-setup")]
    async fn await_cancellable<F: std::future::Future>(
        &mut self,
        future: F,
    ) -> Result<Option<F::Output>> {
        tokio::pin!(future);
        loop {
            tokio::select! {
                output = &mut future => return Ok(Some(output)),
                event = self.events.next() => match event? {
                    Event::Key(key) if key.is_control('c') || key.key == Key::Escape => {
                        return Ok(None)
                    }
                    Event::Terminate => return Err(terminal_terminated()),
                    Event::Resize { width, height } => self.resize(width, height),
                    _ => {}
                }
            }
        }
    }

    fn finish(mut self) -> Result<()> {
        self.frame.clear()?;
        self.guard.restore()?;
        Ok(())
    }

    async fn document(
        &mut self,
        page: &PageSpec,
        init: Option<&InitOptions>,
        diagnostics: &[String],
    ) -> Result<bool> {
        loop {
            let mut lines = self.page_header(page);
            lines.extend(wrap_indented(
                &page.body,
                usize::from(self.width).saturating_sub(6),
            ));
            if let Some(init) = init {
                lines.push(String::new());
                lines.push(format!(
                    "  {}      {}",
                    self.muted("app root"),
                    super::sanitize_terminal_inline(&init.app_root.display().to_string())
                ));
                lines.push(format!(
                    "  {} {}",
                    self.muted("bundle source"),
                    super::sanitize_terminal_inline(&init.source_dir.display().to_string())
                ));
            }
            for diagnostic in diagnostics {
                lines.extend(wrap_indented(
                    &format!("resume note: {diagnostic}"),
                    usize::from(self.width).saturating_sub(6),
                ));
            }
            lines.push(String::new());
            lines.push(format!("  {}", self.muted("enter continue  ·  esc cancel")));
            self.frame.render(&lines)?;
            match self.events.next().await? {
                Event::Key(key) if key.key == Key::Enter => return Ok(true),
                Event::Key(key) if key.key == Key::Escape || key.is_control('c') => {
                    return Ok(false);
                }
                Event::Terminate => return Err(terminal_terminated()),
                Event::Resize { width, height } => self.resize(width, height),
                _ => {}
            }
        }
    }

    async fn text_field(&mut self, title: &str, help: &str, max: usize) -> Result<Option<String>> {
        let mut input = TextInput::new(max);
        loop {
            let mut lines = self.header(title);
            lines.extend(wrap_indented(
                help,
                usize::from(self.width).saturating_sub(6),
            ));
            lines.push(String::new());
            lines.push(format!("  > {}", input.value()));
            lines.push(String::new());
            lines.push("  enter accept  ·  esc cancel".to_string());
            self.frame.render(&lines)?;
            match self.events.next().await? {
                Event::Key(key) => match input.handle_key(key) {
                    InputAction::Submit => return Ok(Some(input.value().to_string())),
                    InputAction::Cancel => return Ok(None),
                    _ if key.is_control('c') => return Ok(None),
                    _ => {}
                },
                Event::Paste(value) => {
                    input.paste(&value);
                }
                Event::Resize { width, height } => self.resize(width, height),
                Event::Terminate => return Err(terminal_terminated()),
                Event::Tick => {}
            }
        }
    }

    async fn secret_field(
        &mut self,
        title: &str,
        help: &str,
        max: usize,
        allow_empty: bool,
    ) -> Result<Option<SecretInput>> {
        let mut input = SecretInput::new(max);
        loop {
            let mut lines = self.header(title);
            lines.extend(wrap_indented(
                help,
                usize::from(self.width).saturating_sub(6),
            ));
            lines.push(String::new());
            lines.push(format!(
                "  > {}",
                if input.is_empty() { "" } else { "[entered]" }
            ));
            lines.push(String::new());
            lines.push("  input hidden  ·  enter accept  ·  esc cancel".to_string());
            self.frame.render(&lines)?;
            match self.events.next().await? {
                Event::Key(key) => match input.handle_key(key) {
                    InputAction::Submit if allow_empty || !input.is_empty() => {
                        return Ok(Some(input));
                    }
                    InputAction::Cancel => return Ok(None),
                    _ if key.is_control('c') => return Ok(None),
                    _ => {}
                },
                Event::Paste(mut value) => {
                    input.paste(&value);
                    value.zeroize();
                }
                Event::Resize { width, height } => self.resize(width, height),
                Event::Terminate => return Err(terminal_terminated()),
                Event::Tick => {}
            }
        }
    }

    async fn confirm(&mut self, title: &str, body: &str) -> Result<bool> {
        loop {
            let mut lines = self.header(title);
            lines.extend(wrap_indented(
                body,
                usize::from(self.width).saturating_sub(6),
            ));
            lines.push(String::new());
            lines.push("  y confirm  ·  n/esc no".to_string());
            self.frame.render(&lines)?;
            match self.events.next().await? {
                Event::Key(key) if key.key == Key::Char('y') || key.key == Key::Enter => {
                    return Ok(true);
                }
                Event::Key(key)
                    if matches!(key.key, Key::Char('n') | Key::Escape) || key.is_control('c') =>
                {
                    return Ok(false);
                }
                Event::Terminate => return Err(terminal_terminated()),
                Event::Resize { width, height } => self.resize(width, height),
                _ => {}
            }
        }
    }

    /// A yes-or-no question with no default: only y or n (or esc, which is
    /// no) answers it; enter does nothing.
    async fn explicit_choice(&mut self, title: &str, body: &str) -> Result<bool> {
        loop {
            let mut lines = self.header(title);
            lines.extend(wrap_indented(
                body,
                usize::from(self.width).saturating_sub(6),
            ));
            lines.push(String::new());
            lines.push("  y yes  ·  n/esc no".to_string());
            self.frame.render(&lines)?;
            match self.events.next().await? {
                Event::Key(key) if key.key == Key::Char('y') => return Ok(true),
                Event::Key(key)
                    if matches!(key.key, Key::Char('n') | Key::Escape) || key.is_control('c') =>
                {
                    return Ok(false);
                }
                Event::Terminate => return Err(terminal_terminated()),
                Event::Resize { width, height } => self.resize(width, height),
                _ => {}
            }
        }
    }

    async fn identity_reveal(&mut self, journal: &Journal) -> Result<bool> {
        let mut full = false;
        loop {
            #[cfg(feature = "model-provider-setup")]
            let next = "enter continue to optional provider setup";
            #[cfg(not(feature = "model-provider-setup"))]
            let next = "enter complete initialization";
            let lines = identity_reveal_lines(&Identities::of(journal), full, next, self.sized());
            self.frame.render(&lines)?;
            match self.events.next().await? {
                Event::Key(key) if key.key == Key::Enter => return Ok(true),
                Event::Key(key) if key.key == Key::Char('f') => full = !full,
                Event::Key(key) if key.key == Key::Escape || key.is_control('c') => {
                    return Ok(false);
                }
                Event::Terminate => return Err(terminal_terminated()),
                Event::Resize { width, height } => self.resize(width, height),
                _ => {}
            }
        }
    }

    #[cfg(feature = "model-provider-setup")]
    async fn provider_selector(
        &mut self,
        providers: &[ProviderSetupProjection],
        configured_keys: &[String],
        warnings: &[String],
    ) -> Result<Option<usize>> {
        let mut items = providers
            .iter()
            .enumerate()
            .map(|(index, provider)| {
                let configured = provider
                    .credential
                    .as_ref()
                    .map(|credential| configured_keys.contains(&credential.secret_name))
                    .unwrap_or(true);
                ListItem::new(
                    &provider.provider_id,
                    format!("{} {}", provider.provider_id, provider.display_name),
                    (
                        index,
                        format!(
                            "{}{}",
                            if provider.recommended {
                                "recommended · "
                            } else {
                                ""
                            },
                            if configured {
                                "configured"
                            } else {
                                "credential needed"
                            }
                        ),
                    ),
                )
            })
            .collect::<Vec<_>>();
        items.push(ListItem::new(
            "skip",
            "skip later",
            (usize::MAX, "finish without a provider".to_string()),
        ));
        let problems = catalog_problem_lines(warnings, usize::from(self.width));
        let mut list = ListState::new(
            items,
            usize::from(self.height)
                .saturating_sub(8 + problems.len())
                .max(1),
        );
        loop {
            let mut lines = self.header("Connect a model provider");
            lines.push("  Options come from the verified installed provider catalog.".to_string());
            lines.push(String::new());
            for (visible, item) in list.visible_window() {
                let selected = Some(visible) == list.selected_visible_index();
                let provider_name = if item.value.0 == usize::MAX {
                    "Skip for now"
                } else {
                    &providers[item.value.0].display_name
                };
                let name_width = usize::from(self.width).saturating_sub(18).clamp(10, 28);
                let provider_name = super::clamp_visible(
                    &super::sanitize_terminal_inline(provider_name),
                    name_width,
                );
                let prefix = format!(
                    "  {} {provider_name:name_width$}  ",
                    if selected { ">" } else { " " },
                );
                let status = super::clamp_visible(
                    &super::sanitize_terminal_inline(&item.value.1),
                    usize::from(self.width)
                        .saturating_sub(super::visible_width(&prefix) + 1)
                        .max(1),
                );
                lines.push(format!("{prefix}{status}"));
            }
            lines.extend(problems.iter().cloned());
            lines.push(String::new());
            lines.push("  enter select  ·  j/k move  ·  esc skip".to_string());
            self.frame.render(&lines)?;
            match self.events.next().await? {
                Event::Key(key) if matches!(key.key, Key::Down | Key::Char('j')) => list.next(),
                Event::Key(key) if matches!(key.key, Key::Up | Key::Char('k')) => list.previous(),
                Event::Key(key) if key.key == Key::PageDown || key.is_control('d') => {
                    list.page_down()
                }
                Event::Key(key) if key.key == Key::PageUp || key.is_control('u') => list.page_up(),
                Event::Key(key) if key.key == Key::Enter => {
                    return Ok(list
                        .selected()
                        .and_then(|item| (item.value.0 != usize::MAX).then_some(item.value.0)));
                }
                Event::Key(key) if key.key == Key::Escape || key.is_control('c') => {
                    return Ok(None);
                }
                Event::Terminate => return Err(terminal_terminated()),
                Event::Resize { width, height } => {
                    self.resize(width, height);
                    list.set_viewport_rows(usize::from(height).saturating_sub(8).max(1));
                }
                _ => {}
            }
        }
    }

    #[cfg(feature = "model-provider-setup")]
    async fn model_selector(
        &mut self,
        provider: &ProviderSetupProjection,
    ) -> Result<Option<ProviderSetupModelProjection>> {
        if provider.models.is_empty() {
            return Ok(None);
        }
        let mut items = provider
            .models
            .iter()
            .enumerate()
            .map(|(index, model)| {
                ListItem::new(
                    &model.name,
                    format!("{} {}", model.name, model.display_name),
                    index,
                )
            })
            .collect::<Vec<_>>();
        items.sort_by_key(|item| !provider.models[item.value].recommended);
        items.push(ListItem::new("skip", "skip no model", usize::MAX));
        let mut list = ListState::new(items, usize::from(self.height).saturating_sub(8).max(1));
        loop {
            let mut lines = self.header(&format!("Choose a {} model", provider.display_name));
            lines.push(String::new());
            for (visible, item) in list.visible_window() {
                let selected = Some(visible) == list.selected_visible_index();
                if item.value == usize::MAX {
                    lines.push(format!(
                        "  {} Skip model selection",
                        if selected { ">" } else { " " }
                    ));
                    continue;
                }
                let model = &provider.models[item.value];
                let context = model
                    .context_window
                    .map(|value| format!("{}k ctx", value / 1000))
                    .unwrap_or_else(|| "context not declared".to_string());
                let pricing = model
                    .pricing
                    .as_ref()
                    .map(|pricing| {
                        format!(
                            " · ${:.2}/${:.2} per M",
                            pricing.input_per_million.display_usd_lossy(),
                            pricing.output_per_million.display_usd_lossy()
                        )
                    })
                    .unwrap_or_default();
                let name_width = usize::from(self.width).saturating_sub(20).clamp(10, 30);
                let model_name = super::clamp_visible(
                    &super::sanitize_terminal_inline(&model.display_name),
                    name_width,
                );
                let prefix = format!(
                    "  {} {model_name:name_width$}  ",
                    if selected { ">" } else { " " },
                );
                let metadata = format!(
                    "{context}{pricing}{}",
                    if model.recommended {
                        " · recommended"
                    } else {
                        ""
                    }
                );
                let metadata = super::clamp_visible(
                    &metadata,
                    usize::from(self.width)
                        .saturating_sub(super::visible_width(&prefix) + 1)
                        .max(1),
                );
                lines.push(format!("{prefix}{metadata}"));
            }
            lines.push(String::new());
            lines.push("  enter select  ·  j/k move  ·  esc skip".to_string());
            self.frame.render(&lines)?;
            match self.events.next().await? {
                Event::Key(key) if matches!(key.key, Key::Down | Key::Char('j')) => list.next(),
                Event::Key(key) if matches!(key.key, Key::Up | Key::Char('k')) => list.previous(),
                Event::Key(key) if key.key == Key::Enter => {
                    return Ok(list.selected().and_then(|item| {
                        (item.value != usize::MAX).then(|| provider.models[item.value].clone())
                    }));
                }
                Event::Key(key) if key.key == Key::Escape || key.is_control('c') => {
                    return Ok(None);
                }
                Event::Terminate => return Err(terminal_terminated()),
                Event::Resize { width, height } => self.resize(width, height),
                _ => {}
            }
        }
    }

    #[cfg(feature = "model-provider-setup")]
    async fn validation_error(&mut self, error: &str) -> Result<ValidationChoice> {
        let mut pager = super::interaction::Pager::new(
            error,
            usize::from(self.width).saturating_sub(6).max(1),
            usize::from(self.height).saturating_sub(8).max(1),
        );
        loop {
            let mut lines = self.header("Provider validation failed");
            lines.extend(
                pager
                    .visible_lines()
                    .iter()
                    .map(|line| format!("  {}", super::sanitize_terminal_inline(line))),
            );
            lines.push(String::new());
            lines.push(
                "  r retry · c change credential · p change provider · s skip · j/k scroll"
                    .to_string(),
            );
            self.frame.render(&lines)?;
            match self.events.next().await? {
                Event::Key(key) if key.is_control('c') => return Ok(ValidationChoice::Skip),
                Event::Key(key) if key.key == Key::Char('r') => return Ok(ValidationChoice::Retry),
                Event::Key(key) if key.key == Key::Char('c') => {
                    return Ok(ValidationChoice::Credential);
                }
                Event::Key(key) if key.key == Key::Char('p') => {
                    return Ok(ValidationChoice::Provider);
                }
                Event::Key(key) if key.key == Key::Char('s') || key.key == Key::Escape => {
                    return Ok(ValidationChoice::Skip);
                }
                Event::Key(key) if matches!(key.key, Key::Down | Key::Char('j')) => pager.down(),
                Event::Key(key) if matches!(key.key, Key::Up | Key::Char('k')) => pager.up(),
                Event::Key(key) if key.key == Key::PageDown || key.is_control('d') => {
                    pager.page_down()
                }
                Event::Key(key) if key.key == Key::PageUp || key.is_control('u') => pager.page_up(),
                Event::Terminate => return Err(terminal_terminated()),
                Event::Resize { width, height } => {
                    self.resize(width, height);
                    pager.set_geometry(
                        usize::from(width).saturating_sub(6).max(1),
                        usize::from(height).saturating_sub(8).max(1),
                    );
                }
                _ => {}
            }
        }
    }

    async fn completion(
        &mut self,
        journal: &Journal,
        #[cfg(feature = "model-provider-setup")] setup: Option<&SetupOutcome>,
    ) -> Result<bool> {
        #[cfg(feature = "model-provider-setup")]
        let facts = completion_facts(journal, setup);
        #[cfg(not(feature = "model-provider-setup"))]
        let facts = completion_facts(journal);
        let mut full = false;
        let mut drawn_at: Option<Instant> = None;
        loop {
            let lines = completion_lines(&Identities::of(journal), &facts, full, self.sized());
            self.frame.render(&lines)?;
            let drawn_at = *drawn_at.get_or_insert_with(Instant::now);
            match self.events.next().await? {
                Event::Key(_) if drawn_at.elapsed() < CARD_SETTLE => {}
                Event::Key(key) if key.key == Key::Char('t') => return Ok(true),
                Event::Key(key) if key.key == Key::Char('f') => full = !full,
                Event::Key(key)
                    if key.key == Key::Enter || key.key == Key::Escape || key.is_control('c') =>
                {
                    return Ok(false);
                }
                Event::Terminate => return Err(terminal_terminated()),
                Event::Resize { width, height } => self.resize(width, height),
                _ => {}
            }
        }
    }

    async fn message(&mut self, title: &str, body: &str) -> Result<()> {
        loop {
            let mut lines = self.header(title);
            lines.extend(wrap_indented(
                body,
                usize::from(self.width).saturating_sub(6),
            ));
            lines.push(String::new());
            lines.push("  enter continue".to_string());
            self.frame.render(&lines)?;
            match self.events.next().await? {
                Event::Key(key)
                    if key.key == Key::Enter || key.key == Key::Escape || key.is_control('c') =>
                {
                    return Ok(());
                }
                Event::Terminate => return Err(terminal_terminated()),
                Event::Resize { width, height } => self.resize(width, height),
                _ => {}
            }
        }
    }

    /// A progress screen: the steps already finished, then the current one.
    fn progress(
        &mut self,
        title: &str,
        done: &[String],
        status: &str,
        detail: Option<&str>,
        cancelling: bool,
    ) -> Result<()> {
        let step = Step {
            done,
            current: status,
            detail,
            cancelling,
        };
        let lines = progress_lines(title, &step, self.spin_frame(), self.sized());
        self.frame.render(&lines)?;
        Ok(())
    }

    /// The capabilities at the terminal's current size.
    fn sized(&self) -> TerminalCapabilities {
        TerminalCapabilities {
            width: usize::from(self.width),
            ..self.capabilities
        }
    }

    fn muted(&self, value: &str) -> String {
        theme::style(value, Tone::Muted, self.capabilities.color)
    }

    fn header(&self, title: &str) -> Vec<String> {
        title_lines(title, self.sized())
    }

    /// The spinner frame for now, advancing with the event tick.
    fn spin_frame(&self) -> usize {
        (self.started.elapsed().as_millis() / EVENT_TICK.as_millis()) as usize
    }

    fn page_header(&self, page: &PageSpec) -> Vec<String> {
        page_header_lines(page, self.sized())
    }
}

// The cards, as plain functions of their data and the terminal, so each one
// can be checked as text. `caps.width` is the terminal's current width.

/// How many leading characters of a fingerprint the cards show; `f` reveals
/// the whole value.
const SHORT_FINGERPRINT: usize = 8;

/// The three identities the cards show, from the journal.
struct Identities<'a> {
    operator: Option<&'a str>,
    node: Option<&'a str>,
    vault: Option<&'a str>,
}

impl<'a> Identities<'a> {
    fn of(journal: &'a Journal) -> Self {
        Self {
            operator: journal.operator_fingerprint.as_deref(),
            node: journal.node_fingerprint.as_deref(),
            vault: journal.vault_fingerprint.as_deref(),
        }
    }
}

/// A progress screen's state: what finished, what is running now.
struct Step<'a> {
    done: &'a [String],
    current: &'a str,
    detail: Option<&'a str>,
    cancelling: bool,
}

fn muted(value: &str, caps: TerminalCapabilities) -> String {
    theme::style(value, Tone::Muted, caps.color)
}

/// A key the operator can press, drawn as a label that stands out.
fn key_label(key: &str, caps: TerminalCapabilities) -> String {
    if caps.color {
        format!("\x1b[30;103m {key} \x1b[0m")
    } else {
        format!("[{key}]")
    }
}

/// A page's own title, under its art when it has some.
fn page_header_lines(page: &PageSpec, caps: TerminalCapabilities) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(ArtVariant::Wordmark) = page.art {
        lines.extend(brand::wordmark(caps));
        lines.push(String::new());
    }
    match page.title_style {
        TitleStyle::Plain if page.art.is_some() => {
            lines.push(format!("  {}", theme::strong(&page.title, caps.color)));
            lines.push(String::new());
        }
        TitleStyle::Plain => lines.extend(title_lines(&page.title, caps)),
        TitleStyle::Acronym => {
            lines.push(format!("  {}", acronym(&page.title, caps.color)));
            lines.push(String::new());
        }
    }
    lines
}

/// A screen title: the brand mark, then the title in bold.
fn title_lines(title: &str, caps: TerminalCapabilities) -> Vec<String> {
    let mark = theme::style(brand::mark(caps.unicode), Tone::Accent, caps.color);
    vec![
        format!("  {mark} {}", theme::strong(title, caps.color)),
        String::new(),
    ]
}

/// A card that reports an outcome: its glyph and heading in the outcome's tone.
fn outcome_lines(tone: Tone, heading: &str, caps: TerminalCapabilities) -> Vec<String> {
    let glyph = theme::style(theme::glyph(tone, caps.unicode), tone, caps.color);
    vec![
        format!("  {glyph} {}", theme::style(heading, tone, caps.color)),
        String::new(),
    ]
}

fn short_fingerprint(value: Option<&str>) -> String {
    match value {
        Some(value) => value.chars().take(SHORT_FINGERPRINT).collect(),
        None => "not available".to_string(),
    }
}

fn fact_row(label: &str, value: &str, caps: TerminalCapabilities) -> String {
    format!("  {}  {value}", muted(&format!("{label:<8}"), caps))
}

fn identity_rows(identities: &Identities, full: bool, caps: TerminalCapabilities) -> Vec<String> {
    let mut lines = Vec::new();
    for (label, value) in [
        ("operator", identities.operator),
        ("node", identities.node),
        ("vault", identities.vault),
    ] {
        if full {
            push_wrapped_value(
                &mut lines,
                &muted(&format!("{label:<8}"), caps),
                value.unwrap_or("not available"),
                u16::try_from(caps.width).unwrap_or(u16::MAX),
            );
        } else {
            lines.push(fact_row(label, &short_fingerprint(value), caps));
        }
    }
    lines
}

fn identity_reveal_lines(
    identities: &Identities,
    full: bool,
    next: &str,
    caps: TerminalCapabilities,
) -> Vec<String> {
    let mut lines = title_lines("Identity reveal", caps);
    lines.extend(identity_rows(identities, full, caps));
    lines.push(String::new());
    lines.extend(wrap_indented(
        "These keys have distinct roles and are not interchangeable.",
        caps.width.saturating_sub(4),
    ));
    lines.push(String::new());
    let ids = if full { "f short ids" } else { "f full ids" };
    lines.push(format!(
        "  {}",
        muted(&format!("{next}  ·  {ids}  ·  esc cancel"), caps)
    ));
    lines
}

fn completion_lines(
    identities: &Identities,
    facts: &[(&'static str, String)],
    full: bool,
    caps: TerminalCapabilities,
) -> Vec<String> {
    let mut lines = outcome_lines(Tone::Good, "INITIALIZED", caps);
    lines.extend(identity_rows(identities, full, caps));
    for (label, value) in facts {
        lines.push(fact_row(label, value, caps));
    }
    lines.push(String::new());
    // The hand-off into the workspace leads, marked by the accent bar, so it
    // is not passed over on the way to enter.
    let bar = theme::style(
        if caps.unicode { "┃" } else { "|" },
        Tone::Accent,
        caps.color,
    );
    lines.push(format!(
        "  {bar} {}  {}  {}",
        key_label("t", caps),
        theme::strong("open the workspace", caps.color),
        muted("ryeos tui", caps)
    ));
    lines.push(format!("    {}  finish", key_label("enter", caps)));
    lines.push(String::new());
    let ids = if full { "f short ids" } else { "f full ids" };
    lines.push(format!("  {}", muted(ids, caps)));
    lines
}

fn progress_lines(
    title: &str,
    step: &Step,
    spin_frame: usize,
    caps: TerminalCapabilities,
) -> Vec<String> {
    let mut lines = title_lines(title, caps);
    let rail = muted(if caps.unicode { "│" } else { "|" }, caps);
    let finished = theme::style(
        theme::glyph(Tone::Good, caps.unicode),
        Tone::Good,
        caps.color,
    );
    for done in step.done {
        push_step(&mut lines, &finished, done, |line| line.to_string(), caps);
        lines.push(format!("  {rail}"));
    }
    let glyph = if step.cancelling {
        theme::style(
            theme::glyph(Tone::Warn, caps.unicode),
            Tone::Warn,
            caps.color,
        )
    } else {
        theme::style(
            theme::spinner(spin_frame, caps.unicode),
            Tone::Accent,
            caps.color,
        )
    };
    push_step(
        &mut lines,
        &glyph,
        step.current,
        |line| theme::strong(line, caps.color),
        caps,
    );
    if let Some(detail) = step.detail {
        for line in wrap_indented(detail, caps.width.saturating_sub(8)) {
            lines.push(format!("   {}", muted(&line, caps)));
        }
    }
    lines.push(String::new());
    lines.push(format!(
        "  {}",
        muted(
            if step.cancelling {
                "waiting for a safe mutation boundary…"
            } else {
                "ctrl+c cancel at a safe boundary"
            },
            caps
        )
    ));
    lines
}

/// The rows after the identities on the completion card and summary.
fn completion_facts(
    journal: &Journal,
    #[cfg(feature = "model-provider-setup")] setup: Option<&SetupOutcome>,
) -> Vec<(&'static str, String)> {
    #[allow(unused_mut)]
    let mut facts = vec![(
        "bundles",
        format!("{} verified", journal.bundles_verified.unwrap_or_default()),
    )];
    #[cfg(feature = "model-provider-setup")]
    {
        facts.push((
            "provider",
            setup
                .map(|setup| {
                    format!(
                        "{} · {}",
                        setup.provider,
                        if setup.connected {
                            "connected"
                        } else {
                            "not validated"
                        }
                    )
                })
                .unwrap_or_else(|| "not configured".to_string()),
        ));
        facts.push((
            "model",
            setup
                .and_then(|setup| setup.model.clone())
                .unwrap_or_else(|| "not selected".to_string()),
        ));
    }
    facts
}

/// A title whose words each start in the accent, so the initials read as a
/// word of their own; the rest is bold.
fn acronym(title: &str, color: bool) -> String {
    title
        .split_whitespace()
        .map(|word| {
            let split = word.chars().next().map_or(0, char::len_utf8);
            let (initial, rest) = word.split_at(split);
            format!(
                "{}{}",
                theme::style(&theme::strong(initial, color), Tone::Accent, color),
                theme::strong(rest, color)
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

impl Drop for FlowUi {
    fn drop(&mut self) {
        let _ = self.frame.clear();
        let _ = self.guard.restore();
    }
}

/// Ask for the node key's password at the operator's terminal: the same
/// hidden-input field the onboarding flow uses, read from the terminal's key
/// events and never from standard input. `None` when the person cancels.
pub(crate) async fn read_unlock_password(
    console: &Console,
    title: &str,
    help: &str,
) -> Result<Option<Zeroizing<String>>> {
    let mut ui = FlowUi::enter(console)?;
    let secret = ui.secret_field(title, help, 256, false).await?;
    ui.finish()?;
    Ok(secret.map(|mut input| input.take_secret()))
}

fn cancelled(ui: FlowUi, console: &Console, journal: &Journal, detail: &str) -> Result<()> {
    ui.finish()?;
    let mut status = StatusBanner::new(Tone::Warn, "INITIALIZATION CANCELLED");
    status.detail = Some(detail.to_string());
    if let Some(fingerprint) = &journal.operator_fingerprint {
        status
            .rows
            .push(Row::key_value("operator preserved", fingerprint));
    }
    console.status(&status)?;
    Ok(())
}

fn render_completion(
    console: &Console,
    journal: &Journal,
    #[cfg(feature = "model-provider-setup")] setup: Option<&SetupOutcome>,
) -> Result<()> {
    let identities = Identities::of(journal);
    let mut status = StatusBanner::new(Tone::Good, "INITIALIZED");
    status.rows = [
        ("operator", identities.operator),
        ("node", identities.node),
        ("vault", identities.vault),
    ]
    .into_iter()
    .map(|(label, value)| Row::key_value(label, short_fingerprint(value)))
    .collect();
    #[cfg(feature = "model-provider-setup")]
    let facts = completion_facts(journal, setup);
    #[cfg(not(feature = "model-provider-setup"))]
    let facts = completion_facts(journal);
    status.rows.extend(
        facts
            .into_iter()
            .map(|(label, value)| Row::key_value(label, value)),
    );
    console.success(&status)?;
    console.text(&next_steps(console.capabilities()).join("\n"))?;
    Ok(())
}

/// What to run next, commands in bold and their purpose muted.
fn next_steps(caps: TerminalCapabilities) -> Vec<String> {
    [
        ("ryeos tui", "open the workspace"),
        ("ryeos help", "browse commands"),
        ("ryeos node doctor", "check node health"),
    ]
    .into_iter()
    .map(|(command, purpose)| {
        format!(
            "{}  {}",
            theme::strong(&format!("{command:<17}"), caps.color),
            muted(purpose, caps)
        )
    })
    .collect()
}

fn nonempty(value: String) -> Option<String> {
    (!value.trim().is_empty()).then_some(value)
}

fn push_wrapped_value(lines: &mut Vec<String>, label: &str, value: &str, width: u16) {
    let prefix = format!("  {label:<8}  ");
    let continuation = " ".repeat(super::visible_width(&prefix));
    let available = usize::from(width)
        .saturating_sub(super::visible_width(&prefix) + 1)
        .max(8);
    let pager = Pager::new(value, available, usize::MAX);
    for (index, part) in pager.visible_lines().iter().enumerate() {
        lines.push(if index == 0 {
            format!("{prefix}{part}")
        } else {
            format!("{continuation}{part}")
        });
    }
}

/// Most wrapped lines of catalog problems the provider card shows.
#[cfg(feature = "model-provider-setup")]
const CATALOG_PROBLEM_LINES: usize = 6;

/// What the provider catalog could not read or verify, in its own words, so
/// the person can tell which record or file is at fault.
#[cfg(feature = "model-provider-setup")]
fn catalog_problem_lines(warnings: &[String], width: usize) -> Vec<String> {
    if warnings.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![format!("  {} provider catalog problem(s):", warnings.len())];
    let wrapped = warnings
        .iter()
        .flat_map(|warning| wrap_indented(warning, width.saturating_sub(4)))
        .collect::<Vec<_>>();
    let omitted = wrapped.len().saturating_sub(CATALOG_PROBLEM_LINES);
    lines.extend(
        wrapped
            .into_iter()
            .take(CATALOG_PROBLEM_LINES)
            .map(|line| format!("  {line}")),
    );
    if omitted > 0 {
        lines.push(format!("    ({omitted} more line(s) not shown)"));
    }
    lines
}

/// One step of the progress list: its glyph, then its name wrapped to the
/// terminal, the later lines under the name. The widest glyph is the ASCII
/// `WARN`, so the name keeps clear of it at any width.
fn push_step(
    lines: &mut Vec<String>,
    glyph: &str,
    name: &str,
    ink: impl Fn(&str) -> String,
    caps: TerminalCapabilities,
) {
    for (index, line) in wrap_indented(name, caps.width.saturating_sub(9))
        .iter()
        .enumerate()
    {
        let line = line.trim_start();
        if index == 0 {
            lines.push(format!("  {glyph}  {}", ink(line)));
        } else {
            lines.push(format!("     {}", ink(line)));
        }
    }
}

fn wrap_indented(value: &str, width: usize) -> Vec<String> {
    let sanitized = value
        .chars()
        .map(|character| {
            if character == '\n' || character == '\t' || !character.is_control() {
                character
            } else {
                '�'
            }
        })
        .collect::<String>();
    Pager::new(&sanitized, width.max(8), usize::MAX)
        .visible_lines()
        .iter()
        .map(|line| format!("  {line}"))
        .collect()
}

fn terminal_terminated() -> anyhow::Error {
    anyhow!("interactive onboarding terminated by signal")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tty::capabilities::HumanOutputMode;

    const OPERATOR: &str = "72ba441d9c0e4f1a8b2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b";
    const NODE: &str = "9544d6961b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e";
    const VAULT: &str = "82f5831f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d";

    fn caps(width: usize, unicode: bool) -> TerminalCapabilities {
        TerminalCapabilities {
            mode: HumanOutputMode::Tty,
            color: false,
            unicode,
            width,
        }
    }

    fn identities() -> Identities<'static> {
        Identities {
            operator: Some(OPERATOR),
            node: Some(NODE),
            vault: Some(VAULT),
        }
    }

    fn facts() -> Vec<(&'static str, String)> {
        vec![("bundles", "15 verified".to_string())]
    }

    fn assert_fits(lines: &[String], width: usize) {
        for line in lines {
            assert!(
                crate::tty::visible_width(line) <= width,
                "line wider than {width}: {line:?}"
            );
        }
    }

    #[test]
    fn completion_card_unicode() {
        assert_eq!(
            completion_lines(&identities(), &facts(), false, caps(80, true)),
            [
                "  ✓ INITIALIZED",
                "",
                "  operator  72ba441d",
                "  node      9544d696",
                "  vault     82f5831f",
                "  bundles   15 verified",
                "",
                "  ┃ [t]  open the workspace  ryeos tui",
                "    [enter]  finish",
                "",
                "  f full ids",
            ]
        );
    }

    #[test]
    fn completion_card_ascii() {
        assert_eq!(
            completion_lines(&identities(), &facts(), false, caps(80, false)),
            [
                "  OK INITIALIZED",
                "",
                "  operator  72ba441d",
                "  node      9544d696",
                "  vault     82f5831f",
                "  bundles   15 verified",
                "",
                "  | [t]  open the workspace  ryeos tui",
                "    [enter]  finish",
                "",
                "  f full ids",
            ]
        );
    }

    #[test]
    fn completion_card_reveals_full_fingerprints() {
        let lines = completion_lines(&identities(), &facts(), true, caps(80, true));
        assert_eq!(lines[2], format!("  operator  {OPERATOR}"));
        assert_eq!(lines[3], format!("  node      {NODE}"));
        assert_eq!(lines[4], format!("  vault     {VAULT}"));
        assert_eq!(lines.last().unwrap(), "  f short ids");
    }

    #[test]
    fn completion_card_marks_the_workspace_key_in_colour() {
        let coloured = TerminalCapabilities {
            color: true,
            ..caps(80, true)
        };
        let lines = completion_lines(&identities(), &facts(), false, coloured);
        assert!(lines[7].contains("\x1b[30;103m t \x1b[0m"));
        assert!(lines[7].contains("\x1b[93m┃\x1b[0m"));
    }

    #[test]
    fn identity_reveal_card() {
        assert_eq!(
            identity_reveal_lines(
                &identities(),
                false,
                "enter complete initialization",
                caps(80, true)
            ),
            [
                "  ◆ Identity reveal",
                "",
                "  operator  72ba441d",
                "  node      9544d696",
                "  vault     82f5831f",
                "",
                "  These keys have distinct roles and are not interchangeable.",
                "",
                "  enter complete initialization  ·  f full ids  ·  esc cancel",
            ]
        );
    }

    #[test]
    fn missing_identities_say_so() {
        let none = Identities {
            operator: None,
            node: None,
            vault: None,
        };
        let lines = completion_lines(&none, &[], false, caps(80, true));
        assert_eq!(lines[2], "  operator  not available");
    }

    fn step<'a>(done: &'a [String], cancelling: bool) -> Step<'a> {
        Step {
            done,
            current: "pinning publisher trust",
            detail: None,
            cancelling,
        }
    }

    #[test]
    fn progress_card_unicode() {
        let done = vec!["preparing node layout".to_string()];
        assert_eq!(
            progress_lines("Initialize ryeos", &step(&done, false), 0, caps(80, true)),
            [
                "  ◆ Initialize ryeos",
                "",
                "  ✓  preparing node layout",
                "  │",
                "  ⠋  pinning publisher trust",
                "",
                "  ctrl+c cancel at a safe boundary",
            ]
        );
    }

    #[test]
    fn progress_card_ascii_while_cancelling() {
        let done = vec!["preparing node layout".to_string()];
        assert_eq!(
            progress_lines("Initialize ryeos", &step(&done, true), 0, caps(80, false)),
            [
                "  * Initialize ryeos",
                "",
                "  OK  preparing node layout",
                "  |",
                "  WARN  pinning publisher trust",
                "",
                "  waiting for a safe mutation boundary…",
            ]
        );
    }

    #[test]
    fn progress_detail_wraps_under_the_current_step() {
        let detail = "verifying signatures for every bundle in the source directory before install";
        let current = Step {
            done: &[],
            current: "verifying bundle signatures",
            detail: Some(detail),
            cancelling: false,
        };
        let lines = progress_lines("Initialize ryeos", &current, 0, caps(40, true));
        assert!(lines.len() > 6);
        assert!(lines[3].starts_with("     "));
        assert_fits(&lines, 40);
    }

    #[test]
    fn a_long_step_name_wraps_under_itself_at_forty_columns() {
        let done = vec!["installing and checking signed bundles".to_string()];
        let current = Step {
            done: &done,
            current: "installing and checking signed bundles",
            detail: None,
            cancelling: false,
        };
        let lines = progress_lines("Initialize ryeos", &current, 0, caps(40, false));
        assert_eq!(
            &lines[2..],
            [
                "  OK  installing and checking signed",
                "     bundles",
                "  |",
                "  .  installing and checking signed",
                "     bundles",
                "",
                "  ctrl+c cancel at a safe boundary",
            ]
        );
        assert_fits(&lines, 40);
    }

    #[test]
    fn next_steps_align_commands() {
        assert_eq!(
            next_steps(caps(80, true)),
            [
                "ryeos tui          open the workspace",
                "ryeos help         browse commands",
                "ryeos node doctor  check node health",
            ]
        );
    }

    #[test]
    fn the_welcome_header_draws_the_wordmark_then_the_acronym() {
        let spec = onboarding_spec::load().unwrap();
        let welcome = &spec.pages[0];
        for (width, unicode) in [(120, true), (50, true), (120, false), (50, false)] {
            let lines = page_header_lines(welcome, caps(width, unicode));
            let art = brand::wordmark(caps(width, unicode));
            assert_eq!(&lines[..art.len()], &art[..]);
            assert_eq!(lines[art.len()], "");
            assert_eq!(
                lines[art.len() + 1],
                "  Ryeos Your Execution Operating System"
            );
            assert_fits(&lines, width);
        }
    }

    #[test]
    fn every_card_fits_a_narrow_terminal() {
        let narrow = caps(48, true);
        let done = vec!["preparing node layout".to_string()];
        assert_fits(
            &completion_lines(&identities(), &facts(), false, narrow),
            48,
        );
        assert_fits(&completion_lines(&identities(), &facts(), true, narrow), 48);
        assert_fits(
            &identity_reveal_lines(&identities(), true, "enter continue", narrow),
            48,
        );
        assert_fits(
            &progress_lines("Initialize ryeos", &step(&done, false), 0, narrow),
            48,
        );
    }

    #[test]
    fn an_acronym_title_prints_plain_without_colour() {
        assert_eq!(
            acronym("Ryeos Your Execution Operating System", false),
            "Ryeos Your Execution Operating System"
        );
    }

    #[test]
    fn an_acronym_title_inks_each_initial_in_the_accent() {
        let inked = acronym("Ryeos Your", true);
        assert_eq!(
            inked,
            "\x1b[93m\x1b[1mR\x1b[0m\x1b[0m\x1b[1myeos\x1b[0m \
             \x1b[93m\x1b[1mY\x1b[0m\x1b[0m\x1b[1mour\x1b[0m"
        );
    }
}

#[cfg(all(test, feature = "model-provider-setup"))]
mod catalog_problem_tests {
    use super::*;

    #[test]
    fn a_catalog_problem_is_shown_in_its_own_words() {
        let lines =
            catalog_problem_lines(&["verified provider 'x' did not resolve".to_string()], 80);
        assert_eq!(
            lines,
            [
                "  1 provider catalog problem(s):",
                "    verified provider 'x' did not resolve",
            ]
        );
        assert!(catalog_problem_lines(&[], 80).is_empty());
    }

    #[test]
    fn long_catalog_problems_are_cut_and_the_cut_is_counted() {
        let warnings = (0..9).map(|n| format!("problem {n}")).collect::<Vec<_>>();
        let lines = catalog_problem_lines(&warnings, 80);
        assert_eq!(lines.len(), CATALOG_PROBLEM_LINES + 2);
        assert_eq!(lines.last().unwrap(), "    (3 more line(s) not shown)");
    }
}
