//! Cross-crate test helpers for code paths that exercise the live
//! parser/composer dispatcher. The dispatcher resolves handler refs
//! through `HandlerRegistry`, which means tests cannot use
//! `HandlerRegistry::empty()` and still expect parsing to succeed —
//! they need the real handler binaries shipped in `bundles/core/`
//! plus a trust store containing the platform-author key, which signs
//! both the descriptor YAML and the binary's item_source.json sidecars
//! in the dev tree.
//!
//! These helpers centralize that wiring so engine, daemon, and tools
//! tests don't keep re-deriving it inline. Build them by enabling the
//! `test-support` feature in `[dev-dependencies]`:
//!
//! ```toml
//! ryeos-engine = { path = "...", features = ["test-support"] }
//! ```
//!
//! Inside the engine crate the module is also visible under `#[cfg(test)]`
//! so unit tests can use it without the feature flag.

use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use lillux::crypto::{DecodePublicKey, VerifyingKey};

use crate::handlers::HandlerRegistry;
use crate::kind_registry::KindRegistry;
use crate::parsers::ParserRegistry;
use crate::parsers::descriptor::ParserDescriptor;
use crate::parsers::dispatcher::ParserDispatcher;
use crate::resolution::TrustClass;
use crate::trust::{TrustStore, TrustedSigner};

/// The repo workspace root (parent of `crates/engine/ryeos-engine/`).
pub fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|p| p.join("bundles").is_dir())
        .expect("workspace root with bundles/ directory")
        .to_path_buf()
}

/// Absolute path to the canonical core bundle shipped in this repo.
pub fn core_bundle_root() -> PathBuf {
    workspace_root().join("bundles/core")
}

/// Absolute path to the knowledge bundle shipped in this repo.
pub fn knowledge_bundle_root() -> PathBuf {
    workspace_root().join("bundles/knowledge")
}

/// Absolute path to the graph bundle shipped in this repo.
pub fn graph_bundle_root() -> PathBuf {
    workspace_root().join("bundles/graph")
}

/// Absolute path to the directive bundle shipped in this repo.
pub fn directive_bundle_root() -> PathBuf {
    workspace_root().join("bundles/directive")
}

/// Absolute path to the ryeos-docs bundle shipped in this repo.
pub fn docs_bundle_root() -> PathBuf {
    workspace_root().join("bundles/ryeos-docs")
}

/// The workflow bundle roots (knowledge, directive, graph) that sit on
/// top of core, in install order.
pub fn workflow_bundle_roots() -> [PathBuf; 3] {
    [
        knowledge_bundle_root(),
        directive_bundle_root(),
        graph_bundle_root(),
    ]
}

/// Platform-author verifying key (`09674c8...`) that signs every
/// artifact shipped in `bundles/core/` and the workflow bundles
/// in the dev tree — kind schemas, handler descriptor YAMLs, and the
/// binary `item_source.json` sidecars all anchor to this single key.
/// Public-key bytes are pinned here so the engine doesn't have to read
/// `<app_root>/.ryeos/node/operator/signing/private_key.pem` from operator state.
///
/// PEM source: `crates/bin/daemon/tests/fixtures/trusted_signers/<fp>.toml`.
pub fn platform_author_verifying_key() -> VerifyingKey {
    const PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
                       MCowBQYDK2VwAyEAARaVpY8d1iAKhKuLuDbEPZIpdRmb10H6QkuuXqNpZA4=\n\
                       -----END PUBLIC KEY-----\n";
    VerifyingKey::from_public_key_pem(PEM).expect("platform-author public key PEM must decode")
}

/// Dev publisher verifying key (`741a8bc6...`) — the key used by
/// `populate-bundles.sh` (via `.dev-keys/PUBLISHER_DEV.pem`) to sign
/// dev-tree bundles. Tests must trust this key because CI and local dev
/// workflows publish with it.
pub fn dev_publisher_verifying_key() -> VerifyingKey {
    // ed25519:sDKyQ9rFxIduNjGtXq6aTrLlAg39177NzCT1+YYqpRk=
    const B64: &str = "sDKyQ9rFxIduNjGtXq6aTrLlAg39177NzCT1+YYqpRk=";
    let bytes: [u8; 32] = base64::engine::general_purpose::STANDARD
        .decode(B64)
        .expect("dev key base64 decode")
        .try_into()
        .expect("dev key must be 32 bytes");
    VerifyingKey::from_bytes(&bytes).expect("dev key must be valid Ed25519")
}

/// Trust store for verifying live core-bundle artifacts. Includes both
/// the platform-author key (`09674c8...`) and the dev publisher key
/// (`741a8bc6...`) so tests work with both official and dev-signed bundles.
pub fn live_trust_store() -> TrustStore {
    let platform_vk = platform_author_verifying_key();
    let platform_fp = lillux::signature::compute_fingerprint(&platform_vk);

    let dev_vk = dev_publisher_verifying_key();
    let dev_fp = lillux::signature::compute_fingerprint(&dev_vk);

    TrustStore::from_signers(vec![
        TrustedSigner {
            fingerprint: platform_fp,
            verifying_key: platform_vk,
            label: Some("test-support: platform author".into()),
        },
        TrustedSigner {
            fingerprint: dev_fp,
            verifying_key: dev_vk,
            label: Some("test-support: dev publisher".into()),
        },
    ])
    // The node registry with no recorded succession: every key owns its own
    // solo principal, as on a node that never rotated a key.
    .with_succession_chain(&[])
}

/// Load the signed kind schemas from the live core, workflow and ryeos-ui bundles.
pub fn load_live_kind_registry() -> KindRegistry {
    let trust_store = live_trust_store();
    KindRegistry::load_base(
        &[
            core_bundle_root()
                .join(crate::AI_DIR)
                .join(crate::KIND_SCHEMAS_DIR),
            knowledge_bundle_root()
                .join(crate::AI_DIR)
                .join(crate::KIND_SCHEMAS_DIR),
            directive_bundle_root()
                .join(crate::AI_DIR)
                .join(crate::KIND_SCHEMAS_DIR),
            graph_bundle_root()
                .join(crate::AI_DIR)
                .join(crate::KIND_SCHEMAS_DIR),
            workspace_root()
                .join("bundles/ryeos-ui")
                .join(crate::AI_DIR)
                .join(crate::KIND_SCHEMAS_DIR),
        ],
        &trust_store,
    )
    .expect("live kind registry must load from bundles/{core,knowledge,directive,graph,ryeos-ui}")
}

/// Load the live `HandlerRegistry` from `bundles/core/`,
/// `bundles/graph/` and `bundles/directive/` using the standard test trust store.
/// Requires that the handler binaries have been built and the bundle
/// manifest signed (e.g. via `populate-bundles.sh`).
///
/// Panics on failure so test bodies stay terse — the registry MUST
/// load for tests that drive the parser/composer dispatcher.
pub fn load_live_handler_registry() -> Arc<HandlerRegistry> {
    let core_root = core_bundle_root();
    let trust_store = live_trust_store();
    let tagged_roots: Vec<(PathBuf, TrustClass)> = vec![
        (core_root, TrustClass::TrustedBundle),
        (graph_bundle_root(), TrustClass::TrustedBundle),
        (directive_bundle_root(), TrustClass::TrustedBundle),
    ];
    let registry = HandlerRegistry::load_base_for_authoring(&tagged_roots, &trust_store)
        .unwrap_or_else(|err| {
            let detail = format!("{err:?}");
            let env_value = std::env::var(SKIP_LIVE_BUNDLES_ENV).ok();
            let thread = std::thread::current();
            panic!(
                "{}",
                live_registry_failure_message(
                    &detail,
                    env_value.as_deref(),
                    live_bundle_bins_present(),
                    thread.name().unwrap_or("<unnamed test thread>"),
                )
            );
        });
    Arc::new(registry)
}

/// Environment variable that lets a bundle-less unit run skip the tests
/// that need the built bundle binaries. Opt-in and explicit: it is for
/// single-crate unit runs in containers that have no built bundle bins,
/// and must never be set in CI.
pub const SKIP_LIVE_BUNDLES_ENV: &str = "RYEOS_TEST_SKIP_LIVE_BUNDLES";

/// Whether the built bin trees (`<bundle>/.ryeos/bin/<host triple>/`) of
/// the bundles `load_live_handler_registry` reads (core, graph, directive)
/// all exist and are non-empty.
pub fn live_bundle_bins_present() -> bool {
    [
        core_bundle_root(),
        graph_bundle_root(),
        directive_bundle_root(),
    ]
    .iter()
    .all(|root| {
        let dir = root
            .join(crate::AI_DIR)
            .join("bin")
            .join(env!("RYEOS_ENGINE_HOST_TRIPLE"));
        std::fs::read_dir(&dir)
            .map(|mut entries| entries.next().is_some())
            .unwrap_or(false)
    })
}

/// Outcome of the skip decision for a test that needs the live bundles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveBundleSkip {
    Run,
    Skip,
}

/// Message for the opt-in variable being set on a CI runner.
pub fn skip_on_ci_refusal_message() -> String {
    format!(
        "{SKIP_LIVE_BUNDLES_ENV}=1 is set on a CI runner (GITHUB_ACTIONS or CI is set). \
         It is never valid on CI: a run that skips tests is not evidence. Unset it."
    )
}

/// Pure skip decision: skip only when the bundle bins are absent and the
/// opt-in variable is exactly `1`. Every other value runs the test. Setting
/// the variable to `1` on CI (`on_ci`) is refused with a panic, never run
/// quietly.
pub fn live_bundle_skip_decision(
    bins_present: bool,
    env_value: Option<&str>,
    on_ci: bool,
) -> LiveBundleSkip {
    if on_ci && env_value == Some("1") {
        panic!("{}", skip_on_ci_refusal_message());
    }
    if !bins_present && env_value == Some("1") {
        LiveBundleSkip::Skip
    } else {
        LiveBundleSkip::Run
    }
}

/// Whether this process runs on CI: `GITHUB_ACTIONS` or `CI` set non-empty.
pub fn running_on_ci() -> bool {
    ["GITHUB_ACTIONS", "CI"]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
}

/// The skip decision for the current process: real bins, real environment.
pub fn live_bundle_skip_decision_now() -> LiveBundleSkip {
    let env_value = std::env::var(SKIP_LIVE_BUNDLES_ENV).ok();
    live_bundle_skip_decision(
        live_bundle_bins_present(),
        env_value.as_deref(),
        running_on_ci(),
    )
}

/// File the skip report appends to: `<target dir>/ryeos-live-bundle-skips.txt`,
/// where the target dir is `CARGO_TARGET_DIR` when set, else `<workspace>/target`.
pub fn live_bundle_skip_report_path() -> PathBuf {
    match std::env::var_os("CARGO_TARGET_DIR") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => workspace_root().join("target"),
    }
    .join("ryeos-live-bundle-skips.txt")
}

/// The one-line skip record for `test_name`.
pub fn live_bundle_skip_line(test_name: &str) -> String {
    format!("SKIPPED (bundle bins absent, {SKIP_LIVE_BUNDLES_ENV}=1): {test_name}")
}

/// Print the skip line to stderr and append it to `report_path`. The test
/// harness captures stderr of passing tests, so the file is the record that
/// survives a run without `--nocapture`. Append failures are ignored (the
/// stderr line is still printed).
pub fn report_live_bundle_skip_to(report_path: &std::path::Path, test_name: &str) {
    use std::io::Write as _;
    let line = live_bundle_skip_line(test_name);
    eprintln!("{line}");
    if let Some(parent) = report_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(report_path)
    {
        let _ = writeln!(file, "{line}");
    }
}

/// Report a skipped test. `fallback_name` is the caller's module path, used
/// when the thread carries no name.
pub fn report_live_bundle_skip(fallback_name: &str) {
    let thread = std::thread::current();
    report_live_bundle_skip_to(
        &live_bundle_skip_report_path(),
        thread.name().unwrap_or(fallback_name),
    );
}

/// Message for a failed live-registry load. Pure so it can be tested
/// without triggering the panic.
pub fn live_registry_failure_message(
    detail: &str,
    env_value: Option<&str>,
    bins_present: bool,
    test_name: &str,
) -> String {
    if !bins_present && env_value == Some("1") {
        return format!(
            "{SKIP_LIVE_BUNDLES_ENV}=1 is set and the bundle bins are absent, but test \
             `{test_name}` reached the live HandlerRegistry without \
             `skip_without_live_bundles!()` as the first statement of the test.\n\n  {detail}"
        );
    }
    let note = format!(
        "\n\nSetting {SKIP_LIVE_BUNDLES_ENV}=1 skips the tests that need the built bundle \
         bins; it is for bundle-less unit runs only, never CI."
    );
    if detail.contains("not in trust store") {
        return format!(
            "PRECONDITION FAILED: bundle bin trees are signed with a key this test \
             harness does not trust.\n\n  {detail}\n\n\
             The harness trusts the platform-author and dev-publisher (741a8bc6\u{2026}) keys \
             only. This usually means bundles/{{core,graph,directive}}/.ryeos/bin was last signed \
             with a different (e.g. operator) key. Re-sign with the dev key:\n\n  \
             ./scripts/populate-bundles.sh --key .dev-keys/PUBLISHER_DEV.pem --owner \"RyeOS Development\"\n\n\
             then re-run. Every live-registry test fails with this same message until then.{note}"
        );
    }
    format!(
        "PRECONDITION FAILED: live HandlerRegistry must load from \
         bundles/{{core,graph,directive}}/: {detail}{note}"
    )
}

/// Put `ryeos_engine::skip_without_live_bundles!();` as the first statement
/// of a test that reaches the live handler registry. When the bundle bins
/// are absent and the opt-in variable is `1`, it prints a visible skip line
/// and returns. `skip_without_live_bundles!(value)` returns `value` instead
/// (for tests returning a `Result`).
#[macro_export]
macro_rules! skip_without_live_bundles {
    () => {
        $crate::__skip_without_live_bundles_with!(
            $crate::test_support::live_bundle_skip_decision_now()
        )
    };
    ($value:expr) => {
        $crate::__skip_without_live_bundles_with!(
            $crate::test_support::live_bundle_skip_decision_now(),
            $value
        )
    };
}

/// Macro body with an injectable decision, so tests can force either arm.
#[doc(hidden)]
#[macro_export]
macro_rules! __skip_without_live_bundles_with {
    ($decision:expr) => {
        if let $crate::test_support::LiveBundleSkip::Skip = $decision {
            $crate::test_support::report_live_bundle_skip(::std::module_path!());
            return;
        }
    };
    ($decision:expr, $value:expr) => {
        if let $crate::test_support::LiveBundleSkip::Skip = $decision {
            $crate::test_support::report_live_bundle_skip(::std::module_path!());
            return $value;
        }
    };
}

/// Build a `ParserDispatcher` whose handler resolutions go through the
/// live registry while the parser-descriptor table is supplied by the
/// caller. Lets tests assemble bespoke parser tables without
/// re-deriving the trust + registry plumbing.
pub fn build_parser_dispatcher_from_roots<I>(parser_descriptors: I) -> ParserDispatcher
where
    I: IntoIterator<Item = (String, ParserDescriptor)>,
{
    ParserDispatcher::new(
        ParserRegistry::from_entries(parser_descriptors),
        load_live_handler_registry(),
    )
}

// ── Signer registry fixtures ────────────────────────────────────────

/// Write the minimal public identity document for `node_key` under
/// `app_root` unless the node already has one, so a fixture that created
/// only the private key can load the signer registry.
pub fn write_node_public_identity(app_root: &std::path::Path, node_vk: &VerifyingKey) {
    let public_path = crate::trust::node_public_identity_path(app_root);
    if public_path.exists() {
        return;
    }
    let doc = serde_json::json!({
        "kind": "identity/v1",
        "principal_id": format!("fp:{}", crate::trust::compute_fingerprint(node_vk)),
        "signing_key": format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(node_vk.as_bytes())
        ),
    });
    std::fs::write(&public_path, doc.to_string()).expect("write fixture public identity");
}

/// Pin `verifying_key` in the node signer registry under `app_root`, the
/// way the trust operations do, so fixtures exercise the real loader.
///
/// The node key is read from `<app_root>/.ryeos/node/identity/private_key.pem`;
/// when the node has no identity yet, one is created along
/// with a minimal public identity document. Returns the pinned fingerprint.
pub fn pin_signer(
    app_root: &std::path::Path,
    verifying_key: &VerifyingKey,
    label: &str,
    role: crate::trust::SignerRole,
    scope: crate::trust::SignerScope,
) -> String {
    let identity_dir = app_root.join(crate::AI_DIR).join("node").join("identity");
    std::fs::create_dir_all(&identity_dir).expect("create fixture node identity dir");
    let key_path = identity_dir.join("private_key.pem");
    let node_key = if key_path.exists() {
        lillux::crypto::load_signing_key(&key_path).expect("load fixture node key")
    } else {
        lillux::crypto::create_signing_key(&key_path).expect("create fixture node key")
    };
    write_node_public_identity(app_root, &node_key.verifying_key());
    pin_signer_with_node_key(app_root, &node_key, verifying_key, label, role, scope)
}

/// Like [`pin_signer`] for fixtures that already own the node signing key.
pub fn pin_signer_with_node_key(
    app_root: &std::path::Path,
    node_key: &lillux::crypto::SigningKey,
    verifying_key: &VerifyingKey,
    label: &str,
    role: crate::trust::SignerRole,
    scope: crate::trust::SignerScope,
) -> String {
    pin_signer_chained(app_root, node_key, verifying_key, label, role, scope, None)
}

/// Pin a signer the way the registry does: the record names a node-signed
/// event appended to the hash-chained key-event log, so the registry verifies
/// and later operations can extend it. `signed_at` fixes the signature time of
/// the record and its event for byte-stable fixtures; `None` signs now.
pub fn pin_signer_chained(
    app_root: &std::path::Path,
    node_key: &lillux::crypto::SigningKey,
    verifying_key: &VerifyingKey,
    label: &str,
    role: crate::trust::SignerRole,
    scope: crate::trust::SignerScope,
    signed_at: Option<&str>,
) -> String {
    let sign = |body: &str| match signed_at {
        Some(at) => lillux::signature::sign_content_at(body, node_key, "#", None, at),
        None => lillux::signature::sign_content(body, node_key, "#", None),
    };
    let mut record = crate::trust::SignerRecord::new(
        verifying_key,
        label,
        role,
        scope,
        crate::trust::SignerStatus::Active,
    );
    let events = crate::trust::events_dir(app_root);
    std::fs::create_dir_all(&events).expect("create fixture key-event dir");
    let mut chain = std::fs::read_dir(&events)
        .expect("read fixture key-event dir")
        .map(|entry| {
            let path = entry.expect("fixture key-event entry").path();
            let text = std::fs::read_to_string(&path).expect("read fixture key event");
            serde_yaml::from_str::<crate::trust::TrustEvent>(
                &lillux::signature::strip_signature_lines(&text),
            )
            .expect("parse fixture key event")
        })
        .collect::<Vec<_>>();
    chain.sort_by_key(|event| event.seq);
    let node_fingerprint = crate::trust::compute_fingerprint(&node_key.verifying_key());
    let event = crate::trust::TrustEvent {
        schema: crate::trust::TRUST_EVENT_SCHEMA.to_string(),
        seq: chain.len() as u64 + 1,
        previous: chain.last().map(crate::trust::TrustEvent::digest),
        kind: crate::trust::TrustEventKind::Pinned,
        signer: record.fingerprint.clone(),
        record_digest: record.content_digest(),
        request_digest: lillux::cas::sha256_hex(b"fixture"),
        operator: node_fingerprint,
        predecessor: None,
    };
    let event_body = serde_yaml::to_string(&event).expect("serialize fixture key event");
    std::fs::write(events.join(event.file_name()), sign(&event_body))
        .expect("write fixture key event");
    record.event = event.digest();
    let dir = crate::trust::signers_dir(app_root);
    std::fs::create_dir_all(&dir).expect("create fixture signer registry dir");
    let body = serde_yaml::to_string(&record).expect("serialize fixture signer record");
    std::fs::write(dir.join(record.file_name()), sign(&body)).expect("write fixture signer record");
    record.fingerprint
}

/// Move the pinned signer `fingerprint` to `status` the way the registry
/// does: append a node-signed `retired` or `revoked` event to the key-event
/// log and rewrite the record, re-signed by the node key, to name it. The
/// node key is read from `<app_root>/.ryeos/node/identity/private_key.pem`.
pub fn set_signer_status(
    app_root: &std::path::Path,
    fingerprint: &str,
    status: crate::trust::SignerStatus,
) {
    let kind = match status {
        crate::trust::SignerStatus::Retired => crate::trust::TrustEventKind::Retired,
        crate::trust::SignerStatus::Revoked => crate::trust::TrustEventKind::Revoked,
        crate::trust::SignerStatus::Active => {
            panic!("set_signer_status moves a signer to retired or revoked only")
        }
    };
    rewrite_signer_chained(app_root, fingerprint, kind, |record| record.status = status);
}

/// Change the pinned signer `fingerprint`'s scope to `scope` the way the
/// registry does: append a node-signed `scope_changed` event to the key-event
/// log and rewrite the record, re-signed by the node key, to name it. The
/// node key is read from `<app_root>/.ryeos/node/identity/private_key.pem`.
pub fn set_signer_scope(
    app_root: &std::path::Path,
    fingerprint: &str,
    scope: crate::trust::SignerScope,
) {
    rewrite_signer_chained(
        app_root,
        fingerprint,
        crate::trust::TrustEventKind::ScopeChanged,
        |record| record.scope = scope,
    );
}

/// Apply `change` to the pinned signer `fingerprint`'s record, append a
/// node-signed `kind` event committing to the new record, and rewrite the
/// record to name that event.
fn rewrite_signer_chained(
    app_root: &std::path::Path,
    fingerprint: &str,
    kind: crate::trust::TrustEventKind,
    change: impl FnOnce(&mut crate::trust::SignerRecord),
) {
    let key_path = app_root
        .join(crate::AI_DIR)
        .join("node")
        .join("identity")
        .join("private_key.pem");
    let node_key = lillux::crypto::load_signing_key(&key_path).expect("load fixture node key");
    let dir = crate::trust::signers_dir(app_root);
    let record_path = dir.join(format!("{fingerprint}.yaml"));
    let text = std::fs::read_to_string(&record_path).expect("read fixture signer record");
    let mut record: crate::trust::SignerRecord =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&text))
            .expect("parse fixture signer record");
    assert_eq!(
        record.file_name(),
        format!("{fingerprint}.yaml"),
        "fixture signer record file name"
    );
    change(&mut record);

    let events = crate::trust::events_dir(app_root);
    let mut chain = std::fs::read_dir(&events)
        .expect("read fixture key-event dir")
        .map(|entry| {
            let path = entry.expect("fixture key-event entry").path();
            let text = std::fs::read_to_string(&path).expect("read fixture key event");
            serde_yaml::from_str::<crate::trust::TrustEvent>(
                &lillux::signature::strip_signature_lines(&text),
            )
            .expect("parse fixture key event")
        })
        .collect::<Vec<_>>();
    chain.sort_by_key(|event| event.seq);
    let event = crate::trust::TrustEvent {
        schema: crate::trust::TRUST_EVENT_SCHEMA.to_string(),
        seq: chain.len() as u64 + 1,
        previous: chain.last().map(crate::trust::TrustEvent::digest),
        kind,
        signer: fingerprint.to_string(),
        record_digest: record.content_digest(),
        request_digest: lillux::cas::sha256_hex(b"fixture"),
        operator: crate::trust::compute_fingerprint(&node_key.verifying_key()),
        predecessor: None,
    };
    let event_body = serde_yaml::to_string(&event).expect("serialize fixture key event");
    std::fs::write(
        events.join(event.file_name()),
        lillux::signature::sign_content(&event_body, &node_key, "#", None),
    )
    .expect("write fixture key event");
    record.event = event.digest();
    let body = serde_yaml::to_string(&record).expect("serialize fixture signer record");
    std::fs::write(
        &record_path,
        lillux::signature::sign_content(&body, &node_key, "#", None),
    )
    .expect("write fixture signer record");
}

/// Record `digests` as what the retired signer `fingerprint` still verifies:
/// write its holdings record, signed by the node key read from
/// `<app_root>/.ryeos/node/identity/private_key.pem`, with mode 0600. Pair with
/// [`set_signer_status`] and [`crate::trust::held_content_digests`].
pub fn write_retired_holdings(
    app_root: &std::path::Path,
    fingerprint: &str,
    digests: std::collections::BTreeSet<String>,
) {
    use std::io::Write as _;
    let key_path = app_root
        .join(crate::AI_DIR)
        .join("node")
        .join("identity")
        .join("private_key.pem");
    let node_key = lillux::crypto::load_signing_key(&key_path).expect("load fixture node key");
    let holdings = crate::trust::RetiredHoldings::new(fingerprint, digests);
    let dir = crate::trust::holdings_dir(app_root);
    std::fs::create_dir_all(&dir).expect("create fixture holdings dir");
    let mut file =
        std::fs::File::create(dir.join(holdings.file_name())).expect("create fixture holdings");
    lillux::set_open_regular_file_mode(&file, 0o600).expect("set fixture holdings mode");
    file.write_all(
        holdings
            .render_signed(&node_key)
            .expect("render fixture holdings")
            .as_bytes(),
    )
    .expect("write fixture holdings");
}

#[cfg(test)]
mod skip_hook_tests {
    use super::*;

    #[test]
    fn only_absent_bins_with_env_one_skip() {
        for present in [true, false] {
            for env in [
                None,
                Some("1"),
                Some("0"),
                Some("true"),
                Some(""),
                Some("yes"),
            ] {
                let expected = if !present && env == Some("1") {
                    LiveBundleSkip::Skip
                } else {
                    LiveBundleSkip::Run
                };
                assert_eq!(
                    live_bundle_skip_decision(present, env, false),
                    expected,
                    "present={present} env={env:?}"
                );
                if env != Some("1") {
                    assert_eq!(
                        live_bundle_skip_decision(present, env, true),
                        LiveBundleSkip::Run,
                        "on ci: present={present} env={env:?}"
                    );
                }
            }
        }
    }

    #[test]
    #[should_panic(expected = "never valid on CI")]
    fn the_variable_on_ci_panics_with_bins_absent() {
        live_bundle_skip_decision(false, Some("1"), true);
    }

    #[test]
    #[should_panic(expected = "RYEOS_TEST_SKIP_LIVE_BUNDLES")]
    fn the_variable_on_ci_panics_with_bins_present() {
        live_bundle_skip_decision(true, Some("1"), true);
    }

    fn forced(decision: LiveBundleSkip, reached_the_body: &mut bool) {
        crate::__skip_without_live_bundles_with!(decision);
        *reached_the_body = true;
    }

    fn forced_value(decision: LiveBundleSkip) -> Result<u8, ()> {
        crate::__skip_without_live_bundles_with!(decision, Ok(1));
        Ok(2)
    }

    #[test]
    fn macro_returns_early_only_on_skip() {
        let mut reached = false;
        forced(LiveBundleSkip::Skip, &mut reached);
        assert!(!reached);
        forced(LiveBundleSkip::Run, &mut reached);
        assert!(reached);
        assert_eq!(forced_value(LiveBundleSkip::Skip), Ok(1));
        assert_eq!(forced_value(LiveBundleSkip::Run), Ok(2));
    }

    #[test]
    fn skip_report_has_the_line_format_and_appends_to_the_file() {
        let dir = std::env::temp_dir().join(format!("skip-report-{}", std::process::id()));
        let path = dir.join("nested").join("skips.txt");
        let _ = std::fs::remove_dir_all(&dir);
        report_live_bundle_skip_to(&path, "a::first");
        report_live_bundle_skip_to(&path, "a::second");
        let text = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            text,
            format!(
                "SKIPPED (bundle bins absent, {SKIP_LIVE_BUNDLES_ENV}=1): a::first\n\
                 SKIPPED (bundle bins absent, {SKIP_LIVE_BUNDLES_ENV}=1): a::second\n"
            )
        );
        assert!(live_bundle_skip_report_path().ends_with("ryeos-live-bundle-skips.txt"));
    }

    #[test]
    fn failure_message_names_the_env_var() {
        let misuse = live_registry_failure_message("boom", Some("1"), false, "t::my_test");
        assert!(misuse.contains(SKIP_LIVE_BUNDLES_ENV));
        assert!(misuse.contains("t::my_test"));
        assert!(misuse.contains("skip_without_live_bundles!()"));

        let plain = live_registry_failure_message("boom", None, true, "t::my_test");
        assert!(plain.contains(SKIP_LIVE_BUNDLES_ENV));
        assert!(plain.contains("never CI"));
        assert!(!plain.contains("reached the live HandlerRegistry"));

        let trust = live_registry_failure_message("x not in trust store", None, false, "t");
        assert!(trust.contains("PRECONDITION FAILED"));
        assert!(trust.contains(SKIP_LIVE_BUNDLES_ENV));
    }
}
