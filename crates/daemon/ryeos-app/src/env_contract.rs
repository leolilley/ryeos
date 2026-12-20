use std::collections::{BTreeMap, HashSet};

use thiserror::Error;

use ryeos_engine::protocol_vocabulary::EnvInjectionSource;

pub const BASE_ALLOWLIST_NAMES: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TMPDIR",
    "RUST_LOG",
    "RUST_BACKTRACE",
    "RYEOSD_TEST_STDERR_DIR",
    // Test-only: lets the graph crash-recovery e2e propagate its
    // checkpoint-park node name into the graph runtime subprocess. Prod-inert
    // (unset in every non-test launch), same pattern as RYEOSD_TEST_STDERR_DIR.
    "RYEOS_GRAPH_TEST_BLOCK_AFTER_CHECKPOINT",
    // Test-only: parks the first directive runtime at an exact durable
    // event/effect boundary for the native-resume crash matrix. This name is
    // absent from every production build's host-environment contract.
    #[cfg(feature = "crash-qualification-test-support")]
    "RYEOS_DIRECTIVE_TEST_BLOCK_AT",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

const DAEMON_ROOT_NAMES: &[&str] = &["RYEOS_APP_ROOT"];

const ENGINE_PLAN_NAMES: &[&str] = &[
    "RYEOS_ITEM_PATH",
    "RYEOS_ITEM_KIND",
    "RYEOS_ITEM_REF",
    "RYEOS_PROJECT_ROOT",
    "RYEOS_SITE_ID",
    "RYEOS_ORIGIN_SITE_ID",
    "RYEOS_EXECUTION_CONTEXT",
    "RYEOS_THREAD_ID",
    "RYEOS_CHAIN_ROOT_ID",
    "RYEOS_EXTERNAL_ROOT",
    "RYEOS_EXTERNAL_DELIVERY",
    "RYEOS_EXTERNAL_DESCRIPTORS",
];

const DAEMON_CALLBACK_NAMES: &[&str] = &[
    "RYEOSD_SOCKET_PATH",
    "RYEOSD_CALLBACK_TOKEN",
    "RYEOSD_THREAD_ID",
    "RYEOSD_PROJECT_STATE_SCOPE",
    "RYEOSD_THREAD_AUTH_TOKEN",
];

const DAEMON_RESUME_NAMES: &[&str] = &["RYEOS_CHECKPOINT_DIR", "RYEOS_RESUME"];

/// Sealed external-realization facts injected per spawn: the canonical JSON
/// of the launch's admitted realization set, so a runtime can reference the
/// identity it executes under without re-observing any content.
const DAEMON_REALIZATION_NAMES: &[&str] = &["RYEOS_EXTERNAL_REALIZATIONS", "RYEOS_ADMITTED_SOURCE"];

const PROXY_AND_CA_NAMES: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "all_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// Test-only crash-cut selector for the daemon's project apply-snapshot
/// handler. Read in-process by the daemon itself; never forwarded into any
/// spawned child environment and absent from production builds.
#[cfg(feature = "crash-qualification-test-support")]
pub const PROJECT_APPLY_TEST_CUT_ENV: &str = "RYEOS_PROJECT_APPLY_TEST_CUT";

/// Test-only crash-cut selector for the scheduler execution-history reset
/// participant, as `<boundary>:<role>`. Read in-process by the offline reset
/// command; never forwarded into any spawned child environment and absent
/// from production builds.
#[cfg(feature = "crash-qualification-test-support")]
pub const SCHEDULER_RESET_TEST_CUT_ENV: &str = "RYEOS_SCHEDULER_RESET_TEST_CUT";

/// Test-only fault selector for a run that fails after its thread exists. Its
/// value names the site that fails (`observe`, `settle` or `spawn`); an unset
/// or unknown value does nothing. Read in-process by the daemon only in a build
/// with `test-support`, never forwarded into any spawned child environment and
/// absent from production builds.
#[cfg(feature = "test-support")]
pub const CALLER_ERROR_FAULT_TEST_ENV: &str = "RYEOS_CALLER_ERROR_FAULT_TEST";

/// Test-only delay, in milliseconds, a project snapshot write waits before it
/// starts, so a test can make a snapshot outlast its run. Read in-process by the
/// daemon only in a build with `test-support`, never forwarded into any spawned
/// child environment and absent from production builds.
#[cfg(feature = "test-support")]
pub const SNAPSHOT_SLOW_TEST_ENV: &str = "RYEOS_SNAPSHOT_SLOW_TEST_MS";

/// Test-only crash-cut selector for the detached spawn: the boundary after the
/// reservation is sealed and before the child's birth transaction. Read
/// in-process by the daemon itself; never forwarded into any spawned child
/// environment and absent from production builds.
#[cfg(feature = "crash-qualification-test-support")]
pub const DETACHED_BIRTH_TEST_CUT_ENV: &str = "RYEOS_DETACHED_BIRTH_TEST_CUT";

/// Test-only crash-cut selector for a launch-window halt: the boundary after
/// a member refused by the shared spend budget halted its window and before
/// the tombstoned members are settled. Read in-process by the daemon itself;
/// never forwarded into any spawned child environment and absent from
/// production builds.
#[cfg(feature = "crash-qualification-test-support")]
pub const LAUNCH_WINDOW_HALT_TEST_CUT_ENV: &str = "RYEOS_LAUNCH_WINDOW_HALT_TEST_CUT";

/// Test-only crash-cut selector for child admission: the boundary after a
/// child's row and its link to the parent are committed and before the
/// parent's lineage event is appended. Read in-process by the daemon itself;
/// never forwarded into any spawned child environment and absent from
/// production builds.
#[cfg(feature = "crash-qualification-test-support")]
pub const CHILD_LINEAGE_TEST_CUT_ENV: &str = "RYEOS_CHILD_LINEAGE_TEST_CUT";

/// Park the calling thread forever at the linked-but-unrecorded boundary of a
/// child's admission when the qualification environment selects it, after
/// announcing it on stderr. The harness SIGKILLs the daemon there, so the
/// lineage event is never appended by the process that admitted the child.
#[cfg(feature = "crash-qualification-test-support")]
pub fn reach_child_lineage_crash_cut() {
    const BOUNDARY: &str = "linked_unrecorded";
    let selected = std::env::var_os(CHILD_LINEAGE_TEST_CUT_ENV);
    if selected.as_deref() != Some(std::ffi::OsStr::new(BOUNDARY)) {
        return;
    }
    eprintln!("{TEST_CRASH_CUT_REACHED_PREFIX}child_lineage:{BOUNDARY}");
    loop {
        std::thread::park();
    }
}

/// Test-only crash-cut selector for the removal of a pending-transition file:
/// the boundary after the file is moved to its quarantine name and before the
/// quarantine is unlinked. Read in-process by the daemon itself; never
/// forwarded into any spawned child environment and absent from production
/// builds.
#[cfg(feature = "crash-qualification-test-support")]
pub const PENDING_REMOVAL_TEST_CUT_ENV: &str = "RYEOS_PENDING_REMOVAL_TEST_CUT";

/// The one boundary [`PENDING_REMOVAL_TEST_CUT_ENV`] selects.
#[cfg(feature = "crash-qualification-test-support")]
pub const PENDING_REMOVAL_CUT_BOUNDARY: &str = "moved_before_unlink";

/// Register the conditional-removal hook that parks a pending-transition
/// file's removal between its quarantine move and its unlink when the
/// qualification environment selects that boundary, after announcing it on
/// stderr. The harness SIGKILLs the daemon there. Only a file named like a
/// chain's pending transition (`<thread id>.json`) is selected, once.
#[cfg(feature = "crash-qualification-test-support")]
pub fn install_pending_removal_cut() {
    lillux::secure_fs::install_conditional_removal_hook(pending_removal_cut);
}

#[cfg(feature = "crash-qualification-test-support")]
fn pending_removal_cut(source: &std::ffi::OsStr, _quarantine: &std::ffi::OsStr) {
    let selected = std::env::var_os(PENDING_REMOVAL_TEST_CUT_ENV);
    if selected.as_deref() != Some(std::ffi::OsStr::new(PENDING_REMOVAL_CUT_BOUNDARY)) {
        return;
    }
    let Some(name) = source.to_str() else {
        return;
    };
    if !(name.starts_with("T-") && name.ends_with(".json")) {
        return;
    }
    eprintln!(
        "{TEST_CRASH_CUT_REACHED_PREFIX}pending_removal:{PENDING_REMOVAL_CUT_BOUNDARY}:{name}"
    );
    loop {
        std::thread::park();
    }
}
/// Test-only crash-cut selector for delivering a followed child's terminal to
/// its suspended parent: the boundary after the terminal is stored on the
/// ready waiter and the parent's resume successor is claimed, before the
/// terminal is spliced into that successor and it launches. Read in-process by
/// the daemon itself; never forwarded into any spawned child environment and
/// absent from production builds.
#[cfg(feature = "crash-qualification-test-support")]
pub const FOLLOW_DELIVERY_TEST_CUT_ENV: &str = "RYEOS_FOLLOW_DELIVERY_TEST_CUT";

/// Test-only crash-cut selector for an owner's candidate publication, as one
/// boundary: `publishing_reserved` (the reservation is rooted and the session
/// is `publishing`, HEAD not yet contacted) or `head_advanced` (HEAD names the
/// candidate, no result fact yet). Read in-process by the daemon itself; never
/// forwarded into any spawned child environment and absent from production
/// builds.
#[cfg(feature = "crash-qualification-test-support")]
pub const CANDIDATE_PUBLICATION_TEST_CUT_ENV: &str = "RYEOS_CANDIDATE_PUBLICATION_TEST_CUT";

/// Line prefix a process writes to stderr when it parks at a selected
/// test-only crash cut, followed by `<site>:<boundary>`. The qualification
/// harness waits for this line and then SIGKILLs the parked process.
#[cfg(feature = "crash-qualification-test-support")]
pub const TEST_CRASH_CUT_REACHED_PREFIX: &str = "ryeos-test-crash-cut-reached ";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvSourceKind {
    BaseAllowlist,
    DaemonRoot,
    DeclaredSecret,
    LaunchSecret,
    EnginePlanEnv,
    RuntimeDescriptor,
    RuntimeInterpreter,
    RuntimePathMutation,
    ProtocolInjection,
    DaemonResume,
    PerSpawnDaemon,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvSourceDetail {
    BaseAllowlist,
    DaemonRoot,
    DeclaredSecret,
    LaunchSecret,
    EnginePlanEnv,
    RuntimeDescriptor,
    RuntimeInterpreter,
    RuntimePathMutation,
    ProtocolInjection { source: EnvInjectionSource },
    DaemonResume,
    PerSpawnDaemon,
}

impl From<EnvSourceKind> for EnvSourceDetail {
    fn from(value: EnvSourceKind) -> Self {
        match value {
            EnvSourceKind::BaseAllowlist => EnvSourceDetail::BaseAllowlist,
            EnvSourceKind::DaemonRoot => EnvSourceDetail::DaemonRoot,
            EnvSourceKind::DeclaredSecret => EnvSourceDetail::DeclaredSecret,
            EnvSourceKind::LaunchSecret => EnvSourceDetail::LaunchSecret,
            EnvSourceKind::EnginePlanEnv => EnvSourceDetail::EnginePlanEnv,
            EnvSourceKind::RuntimeDescriptor => EnvSourceDetail::RuntimeDescriptor,
            EnvSourceKind::RuntimeInterpreter => EnvSourceDetail::RuntimeInterpreter,
            EnvSourceKind::RuntimePathMutation => EnvSourceDetail::RuntimePathMutation,
            EnvSourceKind::ProtocolInjection => {
                panic!("protocol injection env requires EnvSourceDetail::ProtocolInjection")
            }
            EnvSourceKind::DaemonResume => EnvSourceDetail::DaemonResume,
            EnvSourceKind::PerSpawnDaemon => EnvSourceDetail::PerSpawnDaemon,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct EnvBinding {
    pub key: String,
    pub value: String,
    pub source: EnvSourceDetail,
}

impl std::fmt::Debug for EnvBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = formatter.debug_struct("EnvBinding");
        debug.field("key", &self.key);
        if matches!(
            self.source,
            EnvSourceDetail::DeclaredSecret | EnvSourceDetail::LaunchSecret
        ) {
            debug.field("value", &"<elided>");
        } else {
            debug.field("value", &self.value);
        }
        debug.field("source", &self.source).finish()
    }
}

impl EnvBinding {
    pub fn new(key: impl Into<String>, value: impl Into<String>, source: EnvSourceDetail) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
            source,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DaemonRootEnv {
    pub app_root: Option<String>,
}

impl DaemonRootEnv {
    pub fn from_resolution_roots(
        _roots: &ryeos_engine::item_resolution::ResolutionRoots,
        app_root: &std::path::Path,
    ) -> anyhow::Result<Self> {
        let app_root = app_root
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("daemon app root is not valid UTF-8"))?;
        Ok(Self {
            app_root: Some(app_root.to_owned()),
        })
    }
}

#[derive(Debug, Error)]
pub enum EnvContractError {
    #[error("invalid env name `{key}` from {env_source:?}: {reason}")]
    InvalidName {
        key: String,
        env_source: EnvSourceDetail,
        reason: String,
    },

    #[error(
        "env key `{key}` from {new_source:?} would override protected source {existing_source:?}"
    )]
    ProtectedCollision {
        key: String,
        existing_source: EnvSourceDetail,
        new_source: EnvSourceDetail,
    },

    #[error("duplicate env key `{key}` from {env_source:?}")]
    DuplicateWithinSource {
        key: String,
        env_source: EnvSourceDetail,
    },
}

#[derive(Debug, Default)]
pub struct EnvContractBuilder {
    bindings: BTreeMap<String, EnvBinding>,
}

impl EnvContractBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_base_allowlist<I, K, V>(mut self, host_env: I) -> Result<Self, EnvContractError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let allowlist: HashSet<&str> = BASE_ALLOWLIST_NAMES.iter().copied().collect();
        for (key, value) in host_env {
            let key = key.into();
            if allowlist.contains(key.as_str()) {
                self.insert(EnvBinding::new(
                    key,
                    value.into(),
                    EnvSourceDetail::BaseAllowlist,
                ))?;
            }
        }
        Ok(self)
    }

    pub fn with_daemon_roots(mut self, roots: DaemonRootEnv) -> Result<Self, EnvContractError> {
        if let Some(app_root) = roots.app_root {
            self.insert(EnvBinding::new(
                "RYEOS_APP_ROOT",
                app_root,
                EnvSourceDetail::DaemonRoot,
            ))?;
        }
        Ok(self)
    }

    pub fn with_bindings<I>(
        self,
        source: EnvSourceKind,
        bindings: I,
    ) -> Result<Self, EnvContractError>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        if matches!(source, EnvSourceKind::ProtocolInjection) {
            panic!("protocol injection env requires with_typed_bindings")
        }
        if matches!(
            source,
            EnvSourceKind::DeclaredSecret | EnvSourceKind::LaunchSecret
        ) {
            panic!("secret env carries names only; use with_declared_secret_names")
        }
        let detail = EnvSourceDetail::from(source);
        self.with_typed_bindings(
            bindings
                .into_iter()
                .map(|(key, value)| EnvBinding::new(key, value, detail.clone())),
        )
    }

    /// Reserve declared secret names in the contract without their values.
    /// Name validation and collision rules apply; `build` omits them, and the
    /// authorized values join only the final process request.
    pub fn with_declared_secret_names<'a, I>(mut self, names: I) -> Result<Self, EnvContractError>
    where
        I: IntoIterator<Item = &'a str>,
    {
        for name in names {
            self.insert(EnvBinding::new(
                name,
                String::new(),
                EnvSourceDetail::DeclaredSecret,
            ))?;
        }
        Ok(self)
    }

    pub fn with_typed_bindings<I>(mut self, bindings: I) -> Result<Self, EnvContractError>
    where
        I: IntoIterator<Item = EnvBinding>,
    {
        for binding in bindings {
            self.insert(binding)?;
        }
        Ok(self)
    }

    pub fn build(self) -> Vec<(String, String)> {
        self.bindings
            .into_iter()
            .filter(|(_, binding)| binding.source != EnvSourceDetail::DeclaredSecret)
            .map(|(key, binding)| (key, binding.value))
            .collect()
    }

    fn insert(&mut self, binding: EnvBinding) -> Result<(), EnvContractError> {
        validate_binding_name(&binding)?;
        if let Some(existing) = self.bindings.get(&binding.key) {
            if can_replace(existing, &binding) {
                self.bindings.insert(binding.key.clone(), binding);
                return Ok(());
            }
            if existing.source == binding.source {
                return Err(EnvContractError::DuplicateWithinSource {
                    key: binding.key,
                    env_source: binding.source,
                });
            }
            return Err(EnvContractError::ProtectedCollision {
                key: binding.key,
                existing_source: existing.source.clone(),
                new_source: binding.source,
            });
        }
        self.bindings.insert(binding.key.clone(), binding);
        Ok(())
    }
}

pub fn validate_secret_name(name: &str) -> Result<(), EnvContractError> {
    validate_binding_name(&EnvBinding::new(name, "", EnvSourceDetail::DeclaredSecret))
}

fn validate_binding_name(binding: &EnvBinding) -> Result<(), EnvContractError> {
    validate_basic_env_name(&binding.key, &binding.source)?;
    match &binding.source {
        EnvSourceDetail::BaseAllowlist => require_name_in(
            &binding.key,
            &binding.source,
            BASE_ALLOWLIST_NAMES,
            "not in base allowlist",
        ),
        EnvSourceDetail::DaemonRoot => require_name_in(
            &binding.key,
            &binding.source,
            DAEMON_ROOT_NAMES,
            "not a daemon root env name",
        ),
        EnvSourceDetail::DeclaredSecret | EnvSourceDetail::LaunchSecret => {
            validate_application_controlled_name(binding)
        }
        EnvSourceDetail::EnginePlanEnv => require_name_in(
            &binding.key,
            &binding.source,
            ENGINE_PLAN_NAMES,
            "not an engine plan env name",
        ),
        EnvSourceDetail::RuntimeDescriptor => validate_application_controlled_name(binding),
        EnvSourceDetail::RuntimeInterpreter => {
            if binding.key == "RYEOS_PYTHON" {
                Ok(())
            } else {
                validate_application_controlled_name(binding)
            }
        }
        EnvSourceDetail::RuntimePathMutation => {
            if binding.key == "PATH" {
                Ok(())
            } else {
                validate_application_controlled_name(binding)
            }
        }
        EnvSourceDetail::ProtocolInjection { source } => {
            validate_protocol_injection_name(&binding.key, *source, &binding.source)
        }
        EnvSourceDetail::PerSpawnDaemon => {
            if DAEMON_CALLBACK_NAMES.contains(&binding.key.as_str())
                || DAEMON_REALIZATION_NAMES.contains(&binding.key.as_str())
            {
                Ok(())
            } else {
                invalid(
                    &binding.key,
                    &binding.source,
                    "not an allowed daemon per-spawn env name",
                )
            }
        }
        EnvSourceDetail::DaemonResume => require_name_in(
            &binding.key,
            &binding.source,
            DAEMON_RESUME_NAMES,
            "not an allowed daemon resume env name",
        ),
    }
}

fn validate_basic_env_name(key: &str, source: &EnvSourceDetail) -> Result<(), EnvContractError> {
    if key.is_empty() {
        return invalid(key, source, "empty env name");
    }
    if key.contains('=') {
        return invalid(key, source, "env name contains '='");
    }
    if key.contains('\0') {
        return invalid(key, source, "env name contains NUL");
    }
    Ok(())
}

fn validate_application_controlled_name(binding: &EnvBinding) -> Result<(), EnvContractError> {
    ryeos_vault::policy::validate_key_name(&binding.key).map_err(|e| {
        EnvContractError::InvalidName {
            key: binding.key.clone(),
            env_source: binding.source.clone(),
            reason: format!("{e:#}"),
        }
    })?;

    if binding.key.starts_with("RYEOS_") || binding.key.starts_with("RYEOSD_") {
        return invalid(&binding.key, &binding.source, "reserved ryeos env prefix");
    }
    if BASE_ALLOWLIST_NAMES.contains(&binding.key.as_str())
        || DAEMON_ROOT_NAMES.contains(&binding.key.as_str())
        || PROXY_AND_CA_NAMES.contains(&binding.key.as_str())
        || ryeos_vault::policy::is_blocked_name(&binding.key)
    {
        return invalid(
            &binding.key,
            &binding.source,
            "would override protected subprocess env",
        );
    }
    Ok(())
}

fn validate_protocol_injection_name(
    key: &str,
    source: EnvInjectionSource,
    detail: &EnvSourceDetail,
) -> Result<(), EnvContractError> {
    let allowed = matches!(
        (source, key),
        (EnvInjectionSource::CallbackSocketPath, "RYEOSD_SOCKET_PATH")
            | (EnvInjectionSource::CallbackToken, "RYEOSD_CALLBACK_TOKEN")
            | (EnvInjectionSource::ThreadId, "RYE_THREAD_ID")
            | (EnvInjectionSource::ThreadId, "RYEOSD_THREAD_ID")
            | (
                EnvInjectionSource::ProjectStateScope,
                "RYEOSD_PROJECT_STATE_SCOPE"
            )
            | (
                EnvInjectionSource::RuntimeStateRoot,
                "RYEOSD_RUNTIME_STATE_ROOT"
            )
            | (
                EnvInjectionSource::BundleStateHome,
                "RYEOSD_BUNDLE_STATE_HOME"
            )
            | (EnvInjectionSource::ProjectPath, "RYE_PROJECT_PATH")
            | (EnvInjectionSource::ProjectPath, "RYEOS_PROJECT_PATH")
            | (
                EnvInjectionSource::ThreadAuthToken,
                "RYEOSD_THREAD_AUTH_TOKEN"
            )
            | (
                EnvInjectionSource::ActingPrincipal,
                "RYEOSD_ACTING_PRINCIPAL"
            )
    );
    if allowed {
        return Ok(());
    }

    if key.starts_with("RYE_") || key.starts_with("RYEOS_") || key.starts_with("RYEOSD_") {
        return invalid(key, detail, "protected protocol env name/source mismatch");
    }
    if BASE_ALLOWLIST_NAMES.contains(&key)
        || DAEMON_ROOT_NAMES.contains(&key)
        || PROXY_AND_CA_NAMES.contains(&key)
    {
        return invalid(key, detail, "would override protected subprocess env");
    }
    Ok(())
}

fn require_name_in(
    key: &str,
    source: &EnvSourceDetail,
    allowed: &[&str],
    reason: &'static str,
) -> Result<(), EnvContractError> {
    if allowed.contains(&key) {
        Ok(())
    } else {
        invalid(key, source, reason)
    }
}

fn invalid<T>(key: &str, source: &EnvSourceDetail, reason: &str) -> Result<T, EnvContractError> {
    Err(EnvContractError::InvalidName {
        key: key.to_string(),
        env_source: source.clone(),
        reason: reason.to_string(),
    })
}

fn can_replace(existing: &EnvBinding, new: &EnvBinding) -> bool {
    matches!(
        (&existing.source, &new.source),
        (EnvSourceDetail::BaseAllowlist, EnvSourceDetail::DaemonRoot)
            | (
                EnvSourceDetail::BaseAllowlist,
                EnvSourceDetail::RuntimePathMutation
            )
            | (
                EnvSourceDetail::BaseAllowlist,
                EnvSourceDetail::PerSpawnDaemon
            )
    ) && (new.key == "PATH"
        || DAEMON_ROOT_NAMES.contains(&new.key.as_str())
        || DAEMON_CALLBACK_NAMES.contains(&new.key.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host_env(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn declared_secret_policy_allows_application_names() {
        validate_secret_name("SUPABASE_SERVICE_KEY").unwrap();
        validate_secret_name("OXYLABS_PASSWORD").unwrap();
    }

    #[test]
    fn declared_secret_policy_rejects_protected_names() {
        for name in [
            "",
            "BAD=NAME",
            "BAD\0NAME",
            "RYEOS_APP_ROOT",
            "RYEOSD_THREAD_AUTH_TOKEN",
            "RYEOS_PROJECT_SECRET",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "SSL_CERT_FILE",
            "PATH",
            "HOME",
            "PYTHONHOME",
            "LD_AUDIT",
            "LD_DEBUG",
            "DYLD_PRINT_LIBRARIES",
        ] {
            assert!(
                validate_secret_name(name).is_err(),
                "{name:?} should reject"
            );
        }
    }

    #[test]
    fn base_allowlist_copies_only_infrastructure() {
        let env = EnvContractBuilder::new()
            .with_base_allowlist(host_env(&[
                ("PATH", "/bin"),
                ("OPENAI_API_KEY", "secret"),
                ("https_proxy", "http://proxy"),
                ("RYEOS_BROWSER_INTEGRATION", "1"),
                ("RYEOSD_THREAD_AUTH_TOKEN", "bad"),
            ]))
            .unwrap()
            .build();
        let map: BTreeMap<_, _> = env.into_iter().collect();
        assert_eq!(map.get("PATH").map(String::as_str), Some("/bin"));
        assert_eq!(
            map.get("https_proxy").map(String::as_str),
            Some("http://proxy")
        );
        assert!(!map.contains_key("RYEOS_BROWSER_INTEGRATION"));
        assert!(!map.contains_key("OPENAI_API_KEY"));
        assert!(!map.contains_key("RYEOSD_THREAD_AUTH_TOKEN"));
    }

    #[cfg(not(feature = "crash-qualification-test-support"))]
    #[test]
    fn production_base_allowlist_excludes_directive_crash_cut() {
        let env = EnvContractBuilder::new()
            .with_base_allowlist(host_env(&[(
                "RYEOS_DIRECTIVE_TEST_BLOCK_AT",
                "effect_committed",
            )]))
            .unwrap()
            .build();
        let map: BTreeMap<_, _> = env.into_iter().collect();
        assert!(!map.contains_key("RYEOS_DIRECTIVE_TEST_BLOCK_AT"));
    }

    #[cfg(feature = "crash-qualification-test-support")]
    #[test]
    fn crash_qualification_build_forwards_exact_directive_cut() {
        let env = EnvContractBuilder::new()
            .with_base_allowlist(host_env(&[(
                "RYEOS_DIRECTIVE_TEST_BLOCK_AT",
                "effect_committed",
            )]))
            .unwrap()
            .build();
        let map: BTreeMap<_, _> = env.into_iter().collect();
        assert_eq!(
            map.get("RYEOS_DIRECTIVE_TEST_BLOCK_AT").map(String::as_str),
            Some("effect_committed")
        );
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn the_caller_error_fault_selector_is_never_forwarded() {
        let env = EnvContractBuilder::new()
            .with_base_allowlist(host_env(&[(CALLER_ERROR_FAULT_TEST_ENV, "observe")]))
            .unwrap()
            .build();
        let map: BTreeMap<_, _> = env.into_iter().collect();
        assert!(!map.contains_key(CALLER_ERROR_FAULT_TEST_ENV));
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn the_slow_snapshot_selector_is_never_forwarded() {
        let env = EnvContractBuilder::new()
            .with_base_allowlist(host_env(&[(SNAPSHOT_SLOW_TEST_ENV, "100")]))
            .unwrap()
            .build();
        let map: BTreeMap<_, _> = env.into_iter().collect();
        assert!(!map.contains_key(SNAPSHOT_SLOW_TEST_ENV));
    }

    #[cfg(feature = "crash-qualification-test-support")]
    #[test]
    fn in_process_crash_cut_selectors_are_never_forwarded() {
        let env = EnvContractBuilder::new()
            .with_base_allowlist(host_env(&[
                (PROJECT_APPLY_TEST_CUT_ENV, "ref_published"),
                (SCHEDULER_RESET_TEST_CUT_ENV, "purge_armed:main"),
                (DETACHED_BIRTH_TEST_CUT_ENV, "sealed_unborn"),
                (LAUNCH_WINDOW_HALT_TEST_CUT_ENV, "halted_unsettled"),
                (CHILD_LINEAGE_TEST_CUT_ENV, "linked_unrecorded"),
                (PENDING_REMOVAL_TEST_CUT_ENV, "moved_before_unlink"),
                (CANDIDATE_PUBLICATION_TEST_CUT_ENV, "publishing_reserved"),
                (FOLLOW_DELIVERY_TEST_CUT_ENV, "terminal_marked"),
            ]))
            .unwrap()
            .build();
        let map: BTreeMap<_, _> = env.into_iter().collect();
        assert!(!map.contains_key(PROJECT_APPLY_TEST_CUT_ENV));
        assert!(!map.contains_key(SCHEDULER_RESET_TEST_CUT_ENV));
        assert!(!map.contains_key(DETACHED_BIRTH_TEST_CUT_ENV));
        assert!(!map.contains_key(LAUNCH_WINDOW_HALT_TEST_CUT_ENV));
        assert!(!map.contains_key(CHILD_LINEAGE_TEST_CUT_ENV));
        assert!(!map.contains_key(PENDING_REMOVAL_TEST_CUT_ENV));
        assert!(!map.contains_key(CANDIDATE_PUBLICATION_TEST_CUT_ENV));
        assert!(!map.contains_key(FOLLOW_DELIVERY_TEST_CUT_ENV));
    }

    #[test]
    fn daemon_roots_override_host_roots() {
        let env = EnvContractBuilder::new()
            .with_base_allowlist(host_env(&[("RYEOS_APP_ROOT", "/evil-system")]))
            .unwrap()
            .with_daemon_roots(DaemonRootEnv {
                app_root: Some("/real-system".to_string()),
            })
            .unwrap()
            .build();
        let map: BTreeMap<_, _> = env.into_iter().collect();
        assert_eq!(
            map.get("RYEOS_APP_ROOT").map(String::as_str),
            Some("/real-system")
        );
    }

    #[test]
    fn application_secret_cannot_override_base_or_roots() {
        let err = EnvContractBuilder::new()
            .with_base_allowlist(host_env(&[("PATH", "/bin")]))
            .unwrap()
            .with_declared_secret_names(["PATH"])
            .unwrap_err();
        assert!(format!("{err:#}").contains("PATH"));

        let err = EnvContractBuilder::new()
            .with_daemon_roots(DaemonRootEnv {
                app_root: Some("/real-system".to_string()),
            })
            .unwrap()
            .with_declared_secret_names(["RYEOS_APP_ROOT"])
            .unwrap_err();
        assert!(format!("{err:#}").contains("RYEOS_APP_ROOT"));
    }

    #[test]
    fn declared_secret_names_reserve_without_values() {
        let env = EnvContractBuilder::new()
            .with_base_allowlist(host_env(&[("PATH", "/bin")]))
            .unwrap()
            .with_declared_secret_names(["OPENAI_API_KEY"])
            .unwrap()
            .build();
        let map: BTreeMap<_, _> = env.into_iter().collect();
        assert!(!map.contains_key("OPENAI_API_KEY"));
        assert_eq!(map.get("PATH").map(String::as_str), Some("/bin"));

        // A later binding cannot take a reserved secret name.
        let err = EnvContractBuilder::new()
            .with_declared_secret_names(["SHARED_NAME"])
            .unwrap()
            .with_bindings(
                EnvSourceKind::RuntimeDescriptor,
                vec![("SHARED_NAME".to_string(), "x".to_string())],
            )
            .unwrap_err();
        assert!(format!("{err:#}").contains("SHARED_NAME"));
        for reserved in [
            "RYEOS_TOKEN",
            "RYEOSD_SOCKET_PATH",
            "LD_PRELOAD",
            "HTTPS_PROXY",
        ] {
            assert!(
                EnvContractBuilder::new()
                    .with_declared_secret_names([reserved])
                    .is_err(),
                "{reserved}"
            );
        }
    }

    #[test]
    fn secret_binding_debug_elides_value() {
        let binding = EnvBinding::new("API_KEY", "sk-value", EnvSourceDetail::DeclaredSecret);
        let rendered = format!("{binding:?}");
        assert!(
            rendered.contains("API_KEY") && !rendered.contains("sk-value"),
            "{rendered}"
        );
        let plain = EnvBinding::new("PATH", "/bin", EnvSourceDetail::BaseAllowlist);
        assert!(format!("{plain:?}").contains("/bin"));
    }

    #[test]
    fn application_controlled_sources_reject_dynamic_loader_env() {
        for key in ["LD_AUDIT", "LD_DEBUG", "DYLD_PRINT_LIBRARIES"] {
            let err = EnvContractBuilder::new()
                .with_bindings(
                    EnvSourceKind::RuntimeDescriptor,
                    vec![(key.to_string(), "x".to_string())],
                )
                .unwrap_err();
            assert!(format!("{err:#}").contains(key), "got: {err:#}");
            let err = EnvContractBuilder::new()
                .with_declared_secret_names([key])
                .unwrap_err();
            assert!(format!("{err:#}").contains(key), "got: {err:#}");
        }
    }

    #[test]
    fn engine_plan_env_allows_known_ryeos_keys_only() {
        EnvContractBuilder::new()
            .with_bindings(
                EnvSourceKind::EnginePlanEnv,
                vec![
                    ("RYEOS_ITEM_REF".to_string(), "tool:x".to_string()),
                    ("RYEOS_THREAD_ID".to_string(), "thread:x".to_string()),
                    ("RYEOS_CHAIN_ROOT_ID".to_string(), "chain:x".to_string()),
                    (
                        "RYEOS_EXTERNAL_ROOT".to_string(),
                        "/private/root".to_string(),
                    ),
                    (
                        "RYEOS_EXTERNAL_DELIVERY".to_string(),
                        "\"private_descriptor_root\"".to_string(),
                    ),
                    (
                        "RYEOS_EXTERNAL_DESCRIPTORS".to_string(),
                        "{\"schema\":\"ryeos.external_realization_descriptors.v1\",\"realizations\":{\"harness\":7}}".to_string(),
                    ),
                ],
            )
            .unwrap();

        let err = EnvContractBuilder::new()
            .with_bindings(
                EnvSourceKind::EnginePlanEnv,
                vec![("RYEOS_UNKNOWN".to_string(), "x".to_string())],
            )
            .unwrap_err();
        assert!(format!("{err:#}").contains("RYEOS_UNKNOWN"));
    }

    #[test]
    fn per_spawn_daemon_cannot_override_daemon_roots() {
        let err = EnvContractBuilder::new()
            .with_daemon_roots(DaemonRootEnv {
                app_root: Some("/real-system".to_string()),
            })
            .unwrap()
            .with_bindings(
                EnvSourceKind::PerSpawnDaemon,
                vec![("RYEOS_APP_ROOT".to_string(), "/evil".to_string())],
            )
            .unwrap_err();
        assert!(format!("{err:#}").contains("RYEOS_APP_ROOT"));
    }

    #[test]
    fn runtime_interpreter_and_path_mutation_are_narrow() {
        EnvContractBuilder::new()
            .with_bindings(
                EnvSourceKind::RuntimeInterpreter,
                vec![("RYEOS_PYTHON".to_string(), "/venv/bin/python".to_string())],
            )
            .unwrap();
        EnvContractBuilder::new()
            .with_bindings(
                EnvSourceKind::RuntimePathMutation,
                vec![("PATH".to_string(), "/tool:/bin".to_string())],
            )
            .unwrap();
        let pythonpath_err = EnvContractBuilder::new()
            .with_bindings(
                EnvSourceKind::RuntimePathMutation,
                vec![("PYTHONPATH".to_string(), "/tool".to_string())],
            )
            .unwrap_err();
        assert!(format!("{pythonpath_err:#}").contains("PYTHONPATH"));
        assert!(
            EnvContractBuilder::new()
                .with_bindings(
                    EnvSourceKind::RuntimeDescriptor,
                    vec![("RYEOS_PYTHON".to_string(), "bad".to_string())],
                )
                .is_err()
        );
        assert!(
            EnvContractBuilder::new()
                .with_bindings(
                    EnvSourceKind::RuntimeDescriptor,
                    vec![("PATH".to_string(), "bad".to_string())],
                )
                .is_err()
        );
    }

    #[test]
    fn acting_principal_protocol_injection_is_admitted() {
        EnvContractBuilder::new()
            .with_typed_bindings(vec![EnvBinding::new(
                "RYEOSD_ACTING_PRINCIPAL",
                format!("fp:{}", "a".repeat(64)),
                EnvSourceDetail::ProtocolInjection {
                    source: EnvInjectionSource::ActingPrincipal,
                },
            )])
            .unwrap();

        for other in [
            EnvInjectionSource::ThreadId,
            EnvInjectionSource::CallbackToken,
            EnvInjectionSource::ThreadAuthToken,
        ] {
            let err = EnvContractBuilder::new()
                .with_typed_bindings(vec![EnvBinding::new(
                    "RYEOSD_ACTING_PRINCIPAL",
                    "fp:forged",
                    EnvSourceDetail::ProtocolInjection { source: other },
                )])
                .unwrap_err();
            assert!(format!("{err:#}").contains("RYEOSD_ACTING_PRINCIPAL"));
        }
    }

    #[test]
    fn protocol_protected_names_require_matching_source() {
        EnvContractBuilder::new()
            .with_typed_bindings(vec![EnvBinding::new(
                "RYEOSD_THREAD_AUTH_TOKEN",
                "tat",
                EnvSourceDetail::ProtocolInjection {
                    source: EnvInjectionSource::ThreadAuthToken,
                },
            )])
            .unwrap();

        let err = EnvContractBuilder::new()
            .with_typed_bindings(vec![EnvBinding::new(
                "RYEOSD_THREAD_AUTH_TOKEN",
                "callback-token",
                EnvSourceDetail::ProtocolInjection {
                    source: EnvInjectionSource::CallbackToken,
                },
            )])
            .unwrap_err();
        assert!(format!("{err:#}").contains("RYEOSD_THREAD_AUTH_TOKEN"));

        EnvContractBuilder::new()
            .with_typed_bindings(vec![EnvBinding::new(
                "RYEOSD_PROJECT_STATE_SCOPE",
                "a".repeat(64),
                EnvSourceDetail::ProtocolInjection {
                    source: EnvInjectionSource::ProjectStateScope,
                },
            )])
            .unwrap();
        let err = EnvContractBuilder::new()
            .with_typed_bindings(vec![EnvBinding::new(
                "RYEOSD_PROJECT_STATE_SCOPE",
                "a".repeat(64),
                EnvSourceDetail::ProtocolInjection {
                    source: EnvInjectionSource::ThreadId,
                },
            )])
            .unwrap_err();
        assert!(format!("{err:#}").contains("RYEOSD_PROJECT_STATE_SCOPE"));

        EnvContractBuilder::new()
            .with_typed_bindings(vec![EnvBinding::new(
                "RYEOSD_RUNTIME_STATE_ROOT",
                "/state/launch",
                EnvSourceDetail::ProtocolInjection {
                    source: EnvInjectionSource::RuntimeStateRoot,
                },
            )])
            .unwrap();
        let err = EnvContractBuilder::new()
            .with_typed_bindings(vec![EnvBinding::new(
                "RYEOSD_RUNTIME_STATE_ROOT",
                "/project",
                EnvSourceDetail::ProtocolInjection {
                    source: EnvInjectionSource::ProjectPath,
                },
            )])
            .unwrap_err();
        assert!(format!("{err:#}").contains("RYEOSD_RUNTIME_STATE_ROOT"));
    }

    #[test]
    fn bundle_state_home_name_is_bound_to_its_source() {
        EnvContractBuilder::new()
            .with_typed_bindings(vec![EnvBinding::new(
                "RYEOSD_BUNDLE_STATE_HOME",
                "/run/ryeos/bundle-state",
                EnvSourceDetail::ProtocolInjection {
                    source: EnvInjectionSource::BundleStateHome,
                },
            )])
            .unwrap();
        for (name, source) in [
            ("RYEOSD_BUNDLE_STATE_HOME", EnvInjectionSource::ProjectPath),
            ("RYEOSD_STATE_HOME", EnvInjectionSource::BundleStateHome),
        ] {
            let err = EnvContractBuilder::new()
                .with_typed_bindings(vec![EnvBinding::new(
                    name,
                    "/x",
                    EnvSourceDetail::ProtocolInjection { source },
                )])
                .unwrap_err();
            assert!(format!("{err:#}").contains(name));
        }
    }

    #[test]
    fn error_messages_do_not_include_values() {
        let err = EnvContractBuilder::new()
            .with_bindings(
                EnvSourceKind::RuntimeDescriptor,
                vec![("RYEOS_SECRET".to_string(), "super-secret-value".to_string())],
            )
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("RYEOS_SECRET"));
        assert!(!msg.contains("super-secret-value"));
    }
}
