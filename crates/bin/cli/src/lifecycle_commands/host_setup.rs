//! `ryeos node host setup`: provision the administrator-owned host service
//! for an existing node.

use super::*;

#[derive(Parser, Debug)]
// Help comes from the command item, so clap renders none of its own.
#[command(
    name = "ryeos node host setup",
    no_binary_name = true,
    disable_help_flag = true
)]
pub(super) struct NodeHostSetupArgs {
    /// Existing app root (defaults to the normal local node).
    #[arg(long)]
    pub(super) app_root: Option<PathBuf>,

    /// Persist this node's TCP endpoint before installing supervision.
    #[arg(long)]
    pub(super) bind: Option<SocketAddr>,

    /// Persist this node's local lifecycle endpoint before supervision.
    #[arg(long)]
    pub(super) uds_path: Option<PathBuf>,

    /// Required acknowledgement that this installs a root-owned service
    /// association for the current account and node.
    #[arg(long)]
    pub(super) confirm: bool,

    /// Sign the record of the four numbers with this key file instead of the
    /// operator key. The node must let the key apply policy.
    #[arg(long)]
    pub(super) key: Option<PathBuf>,

    /// Override: the enclosing memory ceiling for the node and its worker
    /// scopes, in bytes or with a unit (`8GiB`, `512 MiB`, `2GB`). Derived
    /// from the node profile's rule when not given.
    #[arg(long, value_parser = parse_byte_size)]
    pub(super) node_memory_bytes: Option<u64>,

    /// Override: the enclosing task ceiling for the node and its worker
    /// scopes. Derived from the node profile's rule when not given.
    #[arg(long)]
    pub(super) node_processes: Option<u32>,

    /// Override: memory kept for the daemon inside the node's memory
    /// ceiling, in bytes or with a unit. Derived from the node profile's rule
    /// when not given.
    #[arg(long, value_parser = parse_byte_size)]
    pub(super) controller_reserve_bytes: Option<u64>,

    /// Override: the daemon's oom_score_adj, -999 to -1, set while its start
    /// is still privileged. Derived from the node profile's rule when not
    /// given.
    #[arg(long, allow_hyphen_values = true)]
    pub(super) controller_oom_score_adj: Option<i16>,

    /// The publisher's signing key: owned by the node's account, mode 0600.
    /// The five publisher flags come together or not at all; with them, the
    /// `ryeos-bundle-publisher` beside this installation's binaries runs as a
    /// second supervised service. Its program is never named by a flag.
    #[arg(long, requires = "publisher_bearer_file")]
    pub(super) publisher_key: Option<PathBuf>,

    /// The bearer the daemon shares with the publisher: owned by the node's
    /// account, mode 0600.
    #[arg(long, requires = "publisher_policy")]
    pub(super) publisher_bearer_file: Option<PathBuf>,

    /// The prepared standalone publisher policy for the `official` catalog.
    #[arg(long, requires = "publisher_bundle_release_root")]
    pub(super) publisher_policy: Option<PathBuf>,

    /// Installed bundle-release bundle root the publisher reads.
    #[arg(long, requires = "publisher_bind")]
    pub(super) publisher_bundle_release_root: Option<PathBuf>,

    /// Loopback address the publisher listens on.
    #[arg(long, requires = "publisher_key")]
    pub(super) publisher_bind: Option<SocketAddr>,
}

/// The publisher declared by the five publisher flags, when given.
pub(super) fn declared_bundle_publisher(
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
pub(super) fn verify_bundle_publisher_before_setup(
    app_root: &Path,
    declaration: &ryeos_node::supervision::BundlePublisherDeclaration,
) -> Result<()> {
    let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)
        .map_err(anyhow::Error::new)
        .context("load the node key to read project registrations")?;
    let project_roots: Vec<PathBuf> =
        ryeos_node::project_registry::load_registrations(app_root, &node_key)?
            .into_iter()
            .flat_map(|loaded| {
                loaded
                    .registration
                    .checkouts
                    .into_iter()
                    .map(|checkout| checkout.path)
            })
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
pub(super) fn require_publisher_paths_outside_projects(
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
pub(super) fn host_provision_arguments(
    app_root: &Path,
    account: &lillux::ControllerAccount,
    node_resources: &lillux::NodeHostResources,
    service_path: &[PathBuf],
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
        "--service-path-json".into(),
        ryeos_node::service_path::render_json(service_path)?.into(),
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

pub(super) fn run_node_host_setup_command(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<()> {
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
    let bundle_publisher = declared_bundle_publisher(&args)?;
    let next = next_after_host_setup(args.app_root.as_deref());
    let overrides = ryeos_node_runtime::node_policy::host_setup_rules::Overrides {
        node_memory_bytes: args.node_memory_bytes,
        node_processes: args.node_processes,
        controller_reserve_bytes: args.controller_reserve_bytes,
        controller_oom_score_adj: args.controller_oom_score_adj,
    };
    let existing = ryeos_node::NodeConfig::load_local(args.app_root)?;
    ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(&existing.app_root)?;
    ryeos_node::require_initialized(&existing.app_root)?;
    let derived = super::host_setup_derive::derive_for_node(
        &existing.app_root,
        overrides,
        &ryeos_node_runtime::node_policy::host_setup_rules::ThisMachine,
    )?;
    console.text(&super::host_setup_derive::render(&derived))?;
    let recorded =
        ryeos_node_runtime::node_policy::sections::host_resources::RecordedHostResources::from_derived(
            &derived,
        );
    let node_resources = recorded.node_host_resources();
    node_resources
        .validate()
        .map_err(|refusal| anyhow::anyhow!("{}: {refusal}", refusal.code()))?;
    if let Some(declaration) = &bundle_publisher {
        verify_bundle_publisher_before_setup(&existing.app_root, declaration)?;
    }
    let key = match &args.key {
        Some(path) => lillux::crypto::load_signing_key(path)?,
        None => crate::client_key::load_operator_signing_key(&existing.app_root)?,
    };
    let daemon = installed_daemon()?;
    let captured = capture_service_path();
    if !captured.notes.is_empty() {
        console.text(&render_service_path_notes(&captured.notes))?;
    }
    let service_path: Vec<PathBuf> = captured
        .path
        .split(':')
        .filter(|entry| !entry.is_empty())
        .map(PathBuf::from)
        .collect();
    // The numbers are recorded first: a request the node refuses provisions
    // nothing.
    let (queued, ()) =
        ryeos_node::offline_operation::node_space_edit::host_resources::record_host_resources_then(
            &existing.app_root,
            &recorded,
            &key,
            |_| {
                let config = ryeos_node::supervision::configure_host_endpoints(
                    &existing.app_root,
                    args.bind,
                    args.uds_path,
                )?;
                let account = lillux::ControllerAccount::current().map_err(anyhow::Error::msg)?;
                let arguments = host_provision_arguments(
                    &config.app_root,
                    &account,
                    &node_resources,
                    &service_path,
                    bundle_publisher.as_ref(),
                )?;
                lillux::run_as_administrator(&daemon, &arguments).with_context(|| {
                    format!("run administrator host setup through {}", daemon.display())
                })?;
                crate::host_profile_admin::install_profiles(&config.app_root)
            },
        )?;
    console.text(&format!(
        "recorded the four numbers as policy-apply request {} for `host_resources`, signed by {}; the node applies it at its next start",
        queued.request_digest, queued.signer
    ))?;
    console.text(&next)?;
    Ok(())
}

/// The daemon installed beside this CLI: host maintenance runs exactly it.
/// The installing shell's PATH with version-manager shims resolved to the real
/// tools, read from this process's own environment. Nothing is executed.
fn capture_service_path() -> lillux::shim_path::CapturedPath {
    let var = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|v| v.is_absolute())
    };
    let environment = lillux::shim_path::ShimEnvironment {
        home: var("HOME").unwrap_or_default(),
        asdf_data_dir: var("ASDF_DATA_DIR"),
        asdf_default_tool_versions_filename: std::env::var("ASDF_DEFAULT_TOOL_VERSIONS_FILENAME")
            .ok(),
        mise_data_dir: var("MISE_DATA_DIR"),
        mise_config_dir: var("MISE_CONFIG_DIR"),
        proto_home: var("PROTO_HOME"),
    };
    let path = std::env::var("PATH").unwrap_or_default();
    lillux::shim_path::capture_path(&path, &environment)
}

/// What the capture left out or could not resolve, one line each.
pub(super) fn render_service_path_notes(notes: &[lillux::shim_path::PathNote]) -> String {
    use lillux::shim_path::PathNote;
    let mut text = String::from("service PATH capture:");
    for note in notes {
        match note {
            PathNote::Dropped { entry, reason } => {
                text.push_str(&format!("\n  dropped {entry:?}: {reason}"));
            }
            PathNote::MissingDirectory(directory) => {
                text.push_str(&format!(
                    "\n  kept {} (not a directory now)",
                    directory.display()
                ));
            }
            PathNote::UnresolvedShim {
                manager,
                shim,
                reason,
            } => {
                text.push_str(&format!("\n  left out {manager} shim {shim}: {reason}"));
            }
        }
    }
    text
}

pub(super) fn installed_daemon() -> Result<PathBuf> {
    Ok(std::env::current_exe()
        .context("locate installed ryeos CLI")?
        .parent()
        .context("installed ryeos CLI has no binary directory")?
        .join("ryeosd"))
}

/// The bundle tree an install wrote beside a binary: `<prefix>/share/ryeos`
/// for a binary at `<prefix>/bin/<name>`.
pub(super) fn bundle_source_beside(binary: &Path) -> Result<PathBuf> {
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
