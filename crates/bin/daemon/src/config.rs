//! Daemon CLI entry surface.
//!
//! `Config` (the resolved data struct) lives in `ryeos-app::config`.
//! This module owns the clap-based `Cli` and converts it into a
//! `ConfigSources` for `Config::load`.
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;

pub use ryeos_node_runtime::config::{Config, ConfigSources};

#[derive(Debug, Parser)]
#[command(name = "ryeosd", about = "Rust control plane daemon for Rye OS")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<DaemonCommand>,

    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Override the app root (default: XDG data dir / ryeos)
    #[arg(long)]
    pub app_root: Option<PathBuf>,

    #[arg(long)]
    pub bind: Option<SocketAddr>,

    #[arg(long)]
    pub db_path: Option<PathBuf>,

    #[arg(long)]
    pub uds_path: Option<PathBuf>,

    #[arg(long)]
    pub authorized_keys_dir: Option<PathBuf>,

    /// Resolve stored config conflicts in favor of explicit CLI values.
    #[arg(long)]
    pub force: bool,

    /// Root of the immutable image seed tree this node runs from. A signed
    /// offline policy replacement is seeded from it and from nothing else;
    /// without it that operation is refused. Needs `--substrate-image-digest`.
    #[arg(long, requires = "substrate_image_digest")]
    pub image_seed_root: Option<PathBuf>,

    /// Digest of the substrate image this process runs, `sha256:<hex>`.
    /// A signed offline policy replacement names the image it is for.
    #[arg(long, requires = "image_seed_root")]
    pub substrate_image_digest: Option<String>,

    /// Loopback address of this node's constrained bundle publisher. Host
    /// setup passes it with `--bundle-publisher-bearer-file` when the node's
    /// publisher service is declared; the daemon derives the publisher's base
    /// URL from it and reads nothing about the publisher from its environment
    /// or its app root.
    #[arg(long, requires = "bundle_publisher_bearer_file")]
    pub bundle_publisher_bind: Option<SocketAddr>,

    /// Absolute path of the bearer the daemon shares with its publisher: a
    /// single-link file owned by the node's account, mode exactly 0600.
    #[arg(long, requires = "bundle_publisher_bind")]
    pub bundle_publisher_bearer_file: Option<PathBuf>,

    /// A file the platform's secret store provides, holding the secret the
    /// node's key files are sealed under: an absolute path to a regular file
    /// owned by the daemon's user, mode exactly 0600, outside the app root.
    /// Without a source, key files sealed under one stay locked
    /// (`key_file_locked`); the daemon never waits for one or prompts. The
    /// environment may name a path with `RYEOS_PLATFORM_UNLOCK_FILE`, never
    /// the secret. The source is not part of a credential backup.
    #[arg(long, conflicts_with = "platform_unlock_fd")]
    pub platform_unlock_file: Option<PathBuf>,

    /// An inherited descriptor (3 or above) holding that secret; it is read
    /// once and closed. The environment may name it with
    /// `RYEOS_PLATFORM_UNLOCK_FD`.
    #[arg(long)]
    pub platform_unlock_fd: Option<i32>,

    /// Test-only selection paired with a Lillux-owned inherited channel.
    #[cfg(feature = "handoff-test-support")]
    #[arg(long, hide = true)]
    pub handoff_phase_cut_boundary: Option<String>,

    /// Test-only release gate at the committed scoped-producer reservation.
    #[cfg(feature = "handoff-test-support")]
    #[arg(long, hide = true)]
    pub scoped_reserved_attempt_gate: bool,
}

impl Cli {
    /// Convert the parsed CLI into the plain-data `ConfigSources`
    /// consumed by `ryeos_node_runtime::config::Config::load`.
    pub fn to_sources(&self) -> ConfigSources {
        ConfigSources {
            config_file: self.config.clone(),
            app_root: self.app_root.clone(),
            bind: self.bind,
            db_path: self.db_path.clone(),
            uds_path: self.uds_path.clone(),
            authorized_keys_dir: self.authorized_keys_dir.clone(),
            force: self.force,
        }
    }

    /// The constrained publisher this process was launched to reach, if any.
    pub fn bundle_publisher_launch(&self) -> Option<BundlePublisherLaunch> {
        Some(BundlePublisherLaunch {
            bind: self.bundle_publisher_bind?,
            bearer_file: self.bundle_publisher_bearer_file.clone()?,
        })
    }
}

/// The publisher's launch data as the composition root received it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundlePublisherLaunch {
    pub bind: SocketAddr,
    pub bearer_file: PathBuf,
}

impl BundlePublisherLaunch {
    /// The publisher's base URL, derived from its loopback bind.
    pub fn endpoint(&self) -> anyhow::Result<url::Url> {
        anyhow::ensure!(
            self.bind.ip().is_loopback(),
            "the bundle publisher must bind to a loopback address"
        );
        url::Url::parse(&format!("http://{}/", self.bind))
            .map_err(|error| anyhow::anyhow!("derive bundle publisher endpoint: {error}"))
    }
}

#[derive(Debug, clap::Subcommand)]
pub enum DaemonCommand {
    /// Read-only package preflight for an existing signed node-policy
    /// generation. This is hidden because ordinary operators use `ryeos
    /// node doctor` or the explicit policy-generation reset command.
    #[command(hide = true)]
    InitPolicyPreflight {
        #[arg(long)]
        app_root: PathBuf,
        /// Exact bundle names selected by the installer for the prospective
        /// init. Each must appear in the current signed command policy.
        #[arg(long = "active-bundle")]
        active_bundles: Vec<String>,
        /// Verify only the complete node-signed predecessor occupant when an
        /// explicit clean schema cut has already been selected.
        #[arg(long)]
        schema_cut: bool,
    },
    /// Root-only one-time native host setup. The caller supplies explicit host
    /// selections; no user-writable node policy is consulted here.
    #[command(hide = true)]
    HostProvision {
        #[arg(long)]
        app_root: PathBuf,
        #[arg(long)]
        controller_account_json: String,
        #[arg(long)]
        node_resources_json: String,
        /// The node's declared constrained bundle publisher, as compact
        /// canonical JSON. Host setup passes it last, after
        /// `--node-resources-json`.
        #[arg(long)]
        bundle_publisher_json: Option<String>,
        /// The platform unlock file the supervised daemon is launched with
        /// (`--platform-unlock-file`). Host setup passes it after
        /// `--bundle-publisher-json` when given. Only its path is recorded.
        #[arg(long)]
        platform_unlock_file: Option<PathBuf>,
    },
    /// Root-only retirement of native host services. With `--app-root`, the
    /// service of that node, which must be stopped; with `--orphaned`, every
    /// RyeOS node service whose recorded app root no longer exists.
    #[command(hide = true)]
    HostRetire {
        #[arg(
            long,
            required_unless_present = "orphaned",
            conflicts_with = "orphaned"
        )]
        app_root: Option<PathBuf>,
        #[arg(long)]
        orphaned: bool,
    },
    /// Root-only installer transaction bridge. It owns the shared package
    /// namespace lock; it is neither node configuration nor worker authority.
    #[command(hide = true)]
    HostInstall {
        /// Exact administrator-owned package namespace to protect.
        #[arg(long)]
        package_root: PathBuf,
        #[command(subcommand)]
        action: HostInstallAction,
    },
    /// External installer bridge to shared host-upgrade authority.
    #[command(hide = true)]
    HostUpgrade {
        #[arg(long)]
        app_root: PathBuf,
        /// Exact package-owned daemon path that this installer replaces.
        /// A differently pinned service belongs to another host installation
        /// authority and must be refused before the node is stopped.
        #[arg(long)]
        expected_daemon_path: PathBuf,
        #[arg(long, required_unless_present = "inspect", conflicts_with = "inspect")]
        expected_daemon_sha256: Option<String>,
        #[arg(long, conflicts_with = "action")]
        inspect: bool,
        #[arg(value_enum, required_unless_present = "inspect")]
        action: Option<HostUpgradeAction>,
    },
    /// Administrator-installed service entry; never loads node config as root.
    #[command(hide = true)]
    HostService {
        /// Exact app root selected by the administrator-owned service.
        #[arg(long)]
        app_root: PathBuf,
    },
    /// Administrator-installed publisher entry: runs the node's declared
    /// constrained bundle publisher under the node's account; never loads node
    /// config as root.
    #[command(hide = true)]
    PublisherService {
        /// Exact app root selected by the administrator-owned service.
        #[arg(long)]
        app_root: PathBuf,
    },
    /// Administrator-selected external-supervisor entry. The binding pathname
    /// is consumed only by the privileged bootstrap; the daemon receives an
    /// exact inherited descriptor after Lillux drops credentials.
    #[command(hide = true)]
    HostRuntime {
        #[arg(long)]
        binding: PathBuf,
    },
    /// Print build provenance and exit without loading daemon state.
    BuildInfo {
        /// Print only the baked git revision.
        #[arg(long)]
        revision: bool,

        /// Print only the compiled artifact profile.
        #[arg(long)]
        profile: bool,

        /// Print the compiled optional Cargo features, one per line.
        #[arg(long)]
        features: bool,

        /// Print build provenance, including compiled features, as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Run a service handler in standalone mode (daemon must be stopped).
    RunService {
        /// Canonical service ref, e.g. service:node/status
        service_ref: String,

        /// JSON parameters for the service call
        #[arg(long)]
        params: Option<String>,
    },
}

/// Decode the declared publisher handed to `host-provision`. Only the exact
/// compact canonical JSON of a complete declaration is accepted, so the
/// administrator boundary sees one spelling of each declaration.
/// The administrator's node resources: the envelope, the daemon's reserve
/// and its OOM score. Refusals carry their typed code.
pub fn parse_node_resources(json: &str) -> anyhow::Result<lillux::NodeHostResources> {
    lillux::NodeHostResources::from_json(json)
        .map_err(anyhow::Error::msg)
        .map_err(|error| error.context("parse explicit host node resources"))
}

pub fn parse_bundle_publisher_declaration(
    json: Option<&str>,
) -> anyhow::Result<Option<ryeos_node::supervision::BundlePublisherDeclaration>> {
    let Some(json) = json else {
        return Ok(None);
    };
    let declaration: ryeos_node::supervision::BundlePublisherDeclaration =
        serde_json::from_str(json)
            .map_err(|error| anyhow::anyhow!("parse declared bundle publisher: {error}"))?;
    declaration.validate()?;
    let canonical = lillux::canonical_json(&serde_json::to_value(&declaration)?)?;
    anyhow::ensure!(
        canonical == json,
        "declared bundle publisher must be compact canonical JSON"
    );
    Ok(Some(declaration))
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum HostUpgradeAction {
    Begin,
    ReplacementSafe,
    RestoreReady,
    Finish,
    Observe,
}

#[derive(Debug, clap::Subcommand)]
pub enum HostInstallAction {
    /// Create/prove the package root, retain its exclusive lock and exec the
    /// already-authorized installer. The inherited descriptor is the proof;
    /// the environment only transports its coordinate.
    Acquire {
        #[arg(long)]
        installer: PathBuf,
        #[arg(long)]
        installer_digest: String,
        #[arg(long)]
        prepared: bool,
        #[arg(last = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// Validate the inherited transaction lock after installer exec.
    Validate {
        #[arg(long)]
        transaction_fd: u32,
    },
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn host_upgrade_requires_package_path_and_exact_action_digest_except_for_inspection() {
        let base = ["ryeosd", "host-upgrade", "--app-root", "/home/example/node"];
        assert!(Cli::try_parse_from(base).is_err());
        assert!(
            Cli::try_parse_from(base.into_iter().chain([
                "--expected-daemon-path",
                "/usr/bin/ryeosd",
                "--inspect",
            ]))
            .is_ok()
        );
        assert!(Cli::try_parse_from(base.into_iter().chain(["begin"])).is_err());
        let digest = "a".repeat(64);
        assert!(
            Cli::try_parse_from(base.into_iter().chain([
                "--expected-daemon-path",
                "/usr/bin/ryeosd",
                "--expected-daemon-sha256",
                &digest,
                "begin",
            ]))
            .is_ok()
        );
        assert!(Cli::try_parse_from(base.into_iter().chain(["--inspect", "begin",])).is_err());
    }

    #[test]
    fn host_service_entry_requires_an_explicit_node_without_loading_its_config() {
        assert!(Cli::try_parse_from(["ryeosd", "host-service"]).is_err());
        let cli = Cli::try_parse_from([
            "ryeosd",
            "host-service",
            "--app-root",
            "/home/example/.local/share/ryeos",
        ])
        .unwrap();
        assert!(
            matches!(cli.command, Some(DaemonCommand::HostService { app_root })
            if app_root.as_path() == Path::new("/home/example/.local/share/ryeos"))
        );
    }

    #[test]
    fn external_host_runtime_requires_an_explicit_protected_binding() {
        assert!(Cli::try_parse_from(["ryeosd", "host-runtime"]).is_err());
        let cli = Cli::try_parse_from([
            "ryeosd",
            "host-runtime",
            "--binding",
            "/run/ryeos/host-runtime.json",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(DaemonCommand::HostRuntime { binding })
                if binding.as_path() == Path::new("/run/ryeos/host-runtime.json")
        ));
    }

    #[test]
    fn host_install_requires_a_subcommand_and_preserves_the_original_argument_vector() {
        assert!(
            Cli::try_parse_from([
                "ryeosd",
                "host-install",
                "--package-root",
                "/usr/share/ryeos",
            ])
            .is_err()
        );
        let cli = Cli::try_parse_from([
            "ryeosd",
            "host-install",
            "--package-root",
            "/usr/share/ryeos",
            "acquire",
            "--installer",
            "/checkout/scripts/pkg/install-local-direct.sh",
            "--installer-digest",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--prepared",
            "--",
            "--populate",
            "--all",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(DaemonCommand::HostInstall {
                package_root,
                action: HostInstallAction::Acquire { prepared: true, args, .. },
            }) if package_root.as_path() == Path::new("/usr/share/ryeos")
                && args == vec![OsString::from("--populate"), OsString::from("--all")]
        ));
    }

    #[test]
    fn init_policy_preflight_preserves_explicit_schema_cut_selection() {
        let cli = Cli::try_parse_from([
            "ryeosd",
            "init-policy-preflight",
            "--app-root",
            "/home/example/.local/share/ryeos",
            "--schema-cut",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(DaemonCommand::InitPolicyPreflight {
                app_root,
                schema_cut: true,
                active_bundles,
            }) if app_root.as_path() == Path::new("/home/example/.local/share/ryeos")
                && active_bundles.is_empty()
        ));
    }

    #[test]
    fn init_policy_preflight_retains_selected_bundle_names() {
        let cli = Cli::try_parse_from([
            "ryeosd",
            "init-policy-preflight",
            "--app-root",
            "/home/example/.local/share/ryeos",
            "--active-bundle",
            "core",
            "--active-bundle",
            "test-bundle",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(DaemonCommand::InitPolicyPreflight {
                schema_cut: false,
                active_bundles,
                ..
            }) if active_bundles == ["core", "test-bundle"]
        ));
    }
}

#[cfg(test)]
mod bundle_publisher_launch_tests {
    use super::*;

    fn declaration_json() -> String {
        lillux::canonical_json(&serde_json::json!({
            "key_file": "/srv/publisher/key.pem",
            "bearer_file": "/srv/publisher/bearer",
            "policy_file": "/srv/publisher/policy.json",
            "bundle_release_root": "/srv/publisher/bundle-release",
            "bind": "127.0.0.1:7411"
        }))
        .unwrap()
    }

    #[test]
    fn host_provision_parses_node_resources_and_refuses_them_typed() {
        let good = r#"{"maximum_memory_bytes":268435456,"maximum_processes":64,"controller_reserve_bytes":67108864,"controller_oom_score_adj":-500}"#;
        assert_eq!(
            parse_node_resources(good).unwrap().controller_oom_score_adj,
            -500
        );
        let unkillable = good.replace("-500", "-1000");
        assert!(
            format!("{:#}", parse_node_resources(&unkillable).unwrap_err())
                .contains("node_resources_oom_score_outside_range")
        );
        let whole_envelope = good.replace("67108864", "268435456");
        assert!(
            format!("{:#}", parse_node_resources(&whole_envelope).unwrap_err())
                .contains("node_resources_reserve_outside_envelope")
        );
        let old_shape = r#"{"maximum_memory_bytes":268435456,"maximum_processes":64}"#;
        assert!(
            format!("{:#}", parse_node_resources(old_shape).unwrap_err())
                .contains("node_resources_malformed")
        );
    }

    #[test]
    fn host_provision_takes_the_declared_publisher_as_its_last_argument() {
        let account = r#"{"implementation":"unix","uid":1000,"gid":1000}"#;
        let resources = r#"{"maximum_memory_bytes":268435456,"maximum_processes":64,"controller_reserve_bytes":67108864,"controller_oom_score_adj":-500}"#;
        let json = declaration_json();
        let cli = Cli::try_parse_from([
            "ryeosd",
            "host-provision",
            "--app-root",
            "/home/example/.local/share/ryeos",
            "--controller-account-json",
            account,
            "--node-resources-json",
            resources,
            "--bundle-publisher-json",
            &json,
        ])
        .unwrap();
        let Some(DaemonCommand::HostProvision {
            bundle_publisher_json,
            ..
        }) = cli.command
        else {
            panic!("expected host-provision");
        };
        let declaration = parse_bundle_publisher_declaration(bundle_publisher_json.as_deref())
            .unwrap()
            .unwrap();
        assert_eq!(
            declaration.bind,
            "127.0.0.1:7411".parse::<SocketAddr>().unwrap()
        );

        let cli = Cli::try_parse_from([
            "ryeosd",
            "host-provision",
            "--app-root",
            "/home/example/.local/share/ryeos",
            "--controller-account-json",
            account,
            "--node-resources-json",
            resources,
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(DaemonCommand::HostProvision {
                bundle_publisher_json: None,
                ..
            })
        ));
        assert!(parse_bundle_publisher_declaration(None).unwrap().is_none());
    }

    #[test]
    fn host_provision_refuses_a_publisher_declaration_that_is_not_exact() {
        let mut unknown: serde_json::Value = serde_json::from_str(&declaration_json()).unwrap();
        unknown["cas_root"] = serde_json::json!("/elsewhere");
        let unknown = lillux::canonical_json(&unknown).unwrap();
        assert!(parse_bundle_publisher_declaration(Some(&unknown)).is_err());

        let mut missing: serde_json::Value = serde_json::from_str(&declaration_json()).unwrap();
        missing.as_object_mut().unwrap().remove("policy_file");
        let missing = lillux::canonical_json(&missing).unwrap();
        assert!(parse_bundle_publisher_declaration(Some(&missing)).is_err());

        let spaced = serde_json::to_string_pretty(
            &serde_json::from_str::<serde_json::Value>(&declaration_json()).unwrap(),
        )
        .unwrap();
        assert!(parse_bundle_publisher_declaration(Some(&spaced)).is_err());

        let mut exposed: serde_json::Value = serde_json::from_str(&declaration_json()).unwrap();
        exposed["bind"] = serde_json::json!("0.0.0.0:7411");
        let exposed = lillux::canonical_json(&exposed).unwrap();
        assert!(parse_bundle_publisher_declaration(Some(&exposed)).is_err());
    }

    #[test]
    fn publisher_service_entry_requires_an_explicit_node() {
        assert!(Cli::try_parse_from(["ryeosd", "publisher-service"]).is_err());
        let cli = Cli::try_parse_from([
            "ryeosd",
            "publisher-service",
            "--app-root",
            "/home/example/.local/share/ryeos",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(DaemonCommand::PublisherService { app_root })
                if app_root == std::path::Path::new("/home/example/.local/share/ryeos")
        ));
    }

    #[test]
    fn the_publisher_bind_and_bearer_file_come_together_or_not_at_all() {
        assert!(
            Cli::try_parse_from(["ryeosd"])
                .unwrap()
                .bundle_publisher_launch()
                .is_none()
        );
        assert!(
            Cli::try_parse_from(["ryeosd", "--bundle-publisher-bind", "127.0.0.1:7432"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["ryeosd", "--bundle-publisher-bearer-file", "/run/bearer"])
                .is_err()
        );
        let launch = Cli::try_parse_from([
            "ryeosd",
            "--bundle-publisher-bind",
            "127.0.0.1:7432",
            "--bundle-publisher-bearer-file",
            "/run/bearer",
        ])
        .unwrap()
        .bundle_publisher_launch()
        .unwrap();
        assert_eq!(
            launch.endpoint().unwrap().as_str(),
            "http://127.0.0.1:7432/"
        );
        assert_eq!(launch.bearer_file, PathBuf::from("/run/bearer"));
    }

    #[test]
    fn the_publisher_endpoint_is_loopback_only() {
        let launch = BundlePublisherLaunch {
            bind: "192.0.2.10:7432".parse().unwrap(),
            bearer_file: PathBuf::from("/run/bearer"),
        };
        assert!(launch.endpoint().is_err());
        let launch = BundlePublisherLaunch {
            bind: "[::1]:7432".parse().unwrap(),
            bearer_file: PathBuf::from("/run/bearer"),
        };
        assert_eq!(launch.endpoint().unwrap().as_str(), "http://[::1]:7432/");
    }
}
