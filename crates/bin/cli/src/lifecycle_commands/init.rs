//! `ryeos init`: first run of a node on this machine.

use super::*;

// ── ryeos init ──────────────────────────────────────────────────────

#[derive(Parser, Debug)]
// Help comes from the command item, so clap renders none of its own.
#[command(name = "ryeos init", no_binary_name = true, disable_help_flag = true)]
pub(super) struct InitArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    pub(super) app_root: Option<PathBuf>,

    /// TCP endpoint persisted in this node's bootstrap configuration.
    #[arg(long)]
    pub(super) bind: Option<SocketAddr>,

    /// Local lifecycle endpoint persisted with the TCP endpoint.
    #[arg(long)]
    pub(super) uds_path: Option<PathBuf>,

    /// Source directory containing bundle subdirectories.
    /// Each immediate child with a `.ryeos/` subdirectory is installed as a bundle.
    /// Defaults to the bundle tree beside the running binary
    /// (`<prefix>/share/ryeos` for `<prefix>/bin/ryeos`).
    /// Override for dev (`bundles`), Docker (`/opt/ryeos`), etc.
    #[arg(long)]
    pub(super) source: Option<PathBuf>,

    /// Additional publisher trust doc(s) to pin before verifying bundles.
    /// Each file should be a PUBLISHER_TRUST.toml with public_key and fingerprint.
    /// Repeatable: `--trust-file a.toml --trust-file b.toml`.
    /// Non-official/dev publisher keys must be supplied explicitly.
    #[arg(long = "trust-file", action = clap::ArgAction::Append)]
    pub(super) trust_files: Vec<PathBuf>,

    /// Explicit publisher-signed node init profile from the source-root init
    /// namespace (for example `hosted-workflow`). Required on fresh nodes.
    #[arg(long)]
    pub(super) node_profile: Option<String>,

    /// Host class naming the kind of host this node runs on (for example
    /// `local` for a host the operator runs, `hosted` for a hosting
    /// provider's container). Required with --node-profile; it must be a
    /// class the profile declares, and it selects that profile's floor for
    /// the class. It is fixed at initialization.
    #[arg(long, requires = "node_profile")]
    pub(super) host_class: Option<String>,

    /// Immutable OCI digest of the substrate image executing this node.
    #[arg(long, requires = "substrate_protocol")]
    pub(super) substrate_image_digest: Option<String>,

    /// Nonzero bundle compatibility protocol implemented by that substrate.
    #[arg(long, requires = "substrate_image_digest")]
    pub(super) substrate_protocol: Option<u32>,

    /// Replace an existing complete policy generation from --node-profile in
    /// this same stopped-node init transaction.
    #[arg(
        long,
        requires_all = ["node_profile", "confirm_node_policy_generation_replacement"]
    )]
    pub(super) replace_node_policy_generation: bool,

    /// Keep this section's installed policy during the replacement
    /// (repeatable). Recorded operator sections carry forward on their own.
    #[arg(
        long = "keep-section",
        action = clap::ArgAction::Append,
        requires = "replace_node_policy_generation"
    )]
    pub(super) keep_sections: Vec<String>,

    /// Take this section from the new profile even if an operator applied it
    /// (repeatable).
    #[arg(
        long = "reset-section",
        action = clap::ArgAction::Append,
        requires = "replace_node_policy_generation"
    )]
    pub(super) reset_sections: Vec<String>,

    /// Required acknowledgement for --replace-node-policy-generation.
    #[arg(long, requires = "replace_node_policy_generation")]
    pub(super) confirm_node_policy_generation_replacement: bool,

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
    pub(super) replace_substrate_identity: bool,

    /// Required acknowledgement for --replace-substrate-identity.
    #[arg(long, requires = "replace_substrate_identity")]
    pub(super) confirm_substrate_identity_replacement: bool,

    /// Installed binding (`<section>/<id>`) the bundle replacement may leave
    /// pinning an artifact it removes (repeatable). A replacement that
    /// strands a binding is refused unless each one is named here, and naming
    /// one it does not strand is refused too. The binding stays installed and
    /// `ryeos node doctor` fails it until it is recomposed.
    #[arg(long = "invalidate-binding", action = clap::ArgAction::Append, value_parser = parse_binding_ref)]
    pub(super) invalidate_bindings: Vec<ryeos_app::node_config::coherence::BindingRef>,

    /// An operator key you already hold, as an absolute path outside the app
    /// root to an owner-only (0600) PKCS#8 file. It becomes this node's
    /// operator, signs the init records and the first capacity issuance, and
    /// is never written into the app root; later operator commands find it
    /// through RYEOS_CLIENT_KEY or --signing-key. One key on several nodes
    /// makes a compromise of it a compromise of all of them.
    #[arg(long)]
    pub(super) operator_key: Option<PathBuf>,

    /// Where the key given with --operator-key is held: `file` or
    /// `hardware_store`. The node's genesis records it as you state it, and
    /// the first grant's custody condition accepts only it. Required with
    /// --operator-key.
    #[arg(long, requires = "operator_key")]
    pub(super) operator_custody: Option<String>,

    /// Another identity to hold the first grant, as
    /// `<public key file>=<custody>`: an absolute path outside the app root
    /// to the Ed25519 public key (SPKI PEM) of that identity's key, and
    /// where that key is held (`file` or `hardware_store`). Repeatable. Read
    /// only by a first initialization.
    #[arg(long = "holder", action = clap::ArgAction::Append)]
    pub(super) holders: Vec<String>,

    /// A name for the node, signed into its public identity: 1 to 32
    /// lowercase letters, digits or hyphens, starting with a letter. Public
    /// to anyone who can reach the node, and only a label. Read only by a
    /// first initialization (a later change is `ryeos node rename`); naming
    /// the node here skips the interactive prompts.
    #[arg(long)]
    pub(super) node_name: Option<String>,

    /// The digest of the capabilities an init over a set-up node showed it
    /// would add to the first holder's grant. The first holder's key signs
    /// the addition; nothing is added without this digest.
    #[arg(long)]
    pub(super) confirm_first_holder_scope_additions: Option<String>,

    /// Emit the exact structured initialization report.
    #[arg(long)]
    pub(super) json: bool,

    /// Confirm a first initialization's plan without being asked: the init
    /// item shows the plan and, with no terminal, refuses a first
    /// initialization that does not name this.
    #[arg(long)]
    pub(super) confirm_plan: bool,

    /// Run the typed initialization transaction without interactive prompts.
    /// Package installers and automation should always pass this flag or
    /// `--json` instead of relying on terminal detection.
    #[arg(long, conflicts_with = "json")]
    pub(super) non_interactive: bool,
}

/// `ryeos init` for `argv`, with the first-run plan the init item showed
/// (none for an existing node), which a `--json` report carries as its
/// `plan`.
pub(super) async fn run_init_command_planned(
    argv: &[String],
    console: &crate::tty::Console,
    plan: Option<serde_json::Value>,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<InitArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = args.app_root.unwrap_or_else(default_app_root);
    ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(&app_root)?;
    // A root holding only the superseded control directory is a node from
    // before the rename. A fresh init beside it would mint a second identity,
    // so it is refused here, before the lock or any file exists, naming the
    // rename. Once renamed by hand, init carries the node across.
    ryeos_engine::control_directory::refuse_superseded_control_directory(&app_root)
        .map_err(|refused| anyhow::anyhow!(refused.for_init()))?;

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
        && args.node_name.is_none()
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
    let confirm_scope_additions = args.confirm_first_holder_scope_additions.clone();
    let ceremony = (supplied_key.is_some()
        || !holders.is_empty()
        || args.node_name.is_some()
        || confirm_scope_additions.is_some())
    .then(|| ryeos_node::InitOperatorCeremony {
        profile: ryeos_node::InitOperatorProfile::default(),
        entropy_contribution: None,
        supplied_key,
        holders,
        node_name: args.node_name.clone(),
        confirm_first_holder_scope_additions: confirm_scope_additions,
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
        match plan {
            Some(plan) => {
                let mut value = serde_json::to_value(&report)?;
                value["plan"] = plan;
                crate::tty::write_json(&value)?;
            }
            None => crate::tty::write_json(&report)?,
        }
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
        if let Some(additions) = &report.first_holder_scope_additions {
            console.text(&scope_additions_text(additions))?;
        }
    }
    Ok(())
}

/// The list of capabilities a top-up of the first holder's grant adds, or
/// would add, and the flag that confirms exactly that list.
fn scope_additions_text(additions: &ryeos_node::ScopeAdditions) -> String {
    if additions.additions.is_empty() {
        return if additions.applied {
            format!(
                "Recorded the grant of the first holder {} in the authority log.",
                additions.holder
            )
        } else {
            format!(
                "The grant of the first holder {} is not recorded in the node's authority \
                 log, and the node will not start until it is. To record it, signed with the \
                 first holder's key, run `ryeos init --confirm-first-holder-scope-additions \
                 {}`.",
                additions.holder, additions.confirmation
            )
        };
    }
    let mut lines = vec![if additions.applied {
        format!(
            "Added to the grant of the first holder {}:",
            additions.holder
        )
    } else {
        format!(
            "The grant of the first holder {} lacks these capabilities of the operation table:",
            additions.holder
        )
    }];
    for addition in &additions.additions {
        lines.push(format!(
            "  {} (operation {}{}{})",
            addition.scope,
            addition.operation,
            if addition.authority_bearing {
                ", changes what the node trusts or runs"
            } else {
                ""
            },
            if addition.local_socket_only {
                ", counts only on this node's own machine"
            } else {
                ""
            },
        ));
    }
    if !additions.applied {
        lines.push(format!(
            "To add them, signed with the first holder's key, run `ryeos init \
             --confirm-first-holder-scope-additions {}`.",
            additions.confirmation
        ));
    }
    lines.join("\n")
}
