//! Real daemon process restart with a signed synthetic external adapter bundle.
//!
//! Checks adapter admission/restart and public retained-runtime production and
//! capture prerequisites, not candidate-turn qualification. The latter must
//! dispatch a signed worker and exercise its authenticated provider channel
//! through this same daemon harness.

#![recursion_limit = "256"]

use ryeosd::test_support as common;

mod host_backed_qualification;

use host_backed_qualification::QualificationEndpoint;

#[path = "../../../../tests/e2e/external-execution/support/signed_bundle.rs"]
mod signed_bundle;

#[path = "../../../../tests/e2e/external-execution/support/retained_runtime_producer.rs"]
mod retained_runtime_producer;

#[path = "../../../../tests/e2e/external-execution/support/offline_runtime_input.rs"]
mod offline_runtime_input;

#[path = "../../../../tests/e2e/external-execution/support/native_evaluation.rs"]
mod native_evaluation;

#[path = "../../../../tests/e2e/external-execution/support/public_enrollment.rs"]
mod public_enrollment;

#[path = "../../../../tests/e2e/external-execution/support/public_launch.rs"]
mod public_launch;

#[path = "../../../../tests/e2e/external-execution/support/public_enrollment_flow.rs"]
mod public_enrollment_flow;

#[path = "../../../../tests/e2e/external-execution/support/public_native_evaluation_flow.rs"]
mod public_native_evaluation_flow;

#[path = "../../../../tests/e2e/external-execution/support/public_verifier_input_flow.rs"]
mod public_verifier_input_flow;

#[path = "../../../../tests/e2e/external-execution/support/public_native_mechanism_flow.rs"]
mod public_native_mechanism_flow;

#[path = "../../../../tests/e2e/external-execution/support/codex_runtime_producer.rs"]
mod codex_runtime_producer;

#[path = "../../../../tests/e2e/external-execution/support/candidate_requirement.rs"]
mod candidate_requirement;

#[path = "../../../../tests/e2e/external-execution/support/independent_verifier_scenario.rs"]
mod independent_verifier_scenario;

#[cfg(all(unix, feature = "handoff-test-support"))]
#[path = "../../../../tests/e2e/external-execution/support/independent_verifier_race.rs"]
mod independent_verifier_race;

#[path = "../../../../tests/e2e/external-execution/support/admitted_worker_evidence.rs"]
mod admitted_worker_evidence;

#[path = "../../../../tests/e2e/external-execution/support/ordinary_direct.rs"]
mod ordinary_direct;

#[path = "../../../../tests/e2e/external-execution/support/ordinary_evidence.rs"]
mod ordinary_evidence;

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use common::DaemonHarness;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use ryeos_state::external_content::products::ProductCaptureEvidence;
use serde_json::{Value, json};

#[test]
fn signed_codex_worker_source_admits_direct_qualification_profile() -> anyhow::Result<()> {
    use anyhow::ensure;

    let admitted = admit_signed_codex_worker()?;
    let requirement = admitted
        .profile
        .external_candidate_requirement()?
        .ok_or_else(|| anyhow::anyhow!("admitted Codex Worker has no external candidate"))?;
    let mut fixture_requirement = candidate_requirement::real_codex_requirement();
    fixture_requirement.runtime_product_declaration_id = "guest-runtime".into();
    fixture_requirement
        .required_lifecycle_capabilities
        .insert(ryeos_external_execution_contract::LifecycleCapability::ExactTerminalObservation);
    ensure!(
        requirement == fixture_requirement
            && requirement.provider_declaration_id == "codex-hosted"
            && requirement.runtime_product_declaration_id == "guest-runtime"
            && lillux::valid_hash(&admitted.source.binding_hash)
            && lillux::valid_hash(&admitted.source.content_manifest_hash)
            && lillux::valid_hash(&admitted.profile.profile_hash)
            && lillux::valid_hash(&admitted.signed_effective_definition_digest)
            && lillux::valid_hash(&admitted.preselection_effective_definition_digest),
        "signed Codex Worker admission changed the direct qualification identity"
    );
    eprintln!(
        "signed Codex Worker admission: {}",
        json!({
            "source_binding_hash":admitted.source.binding_hash,
            "source_content_manifest_hash":admitted.source.content_manifest_hash,
            "profile_hash":admitted.profile.profile_hash,
            "bundle_generation_identity":admitted.bundle_generation_identity,
            "signed_effective_definition_digest":admitted.signed_effective_definition_digest,
            "preselection_effective_definition_digest":admitted.preselection_effective_definition_digest,
        })
    );
    Ok(())
}

fn admit_signed_codex_worker() -> anyhow::Result<admitted_worker_evidence::AdmittedWorkerEvidence> {
    use anyhow::ensure;
    use std::sync::Arc;

    let root = tempfile::tempdir()?;
    let (_state_owner, mut state) = ryeos_app::state::test_support::build(root.path())?;
    let core = ryeos_engine::test_support::core_bundle_root();
    let workflow = ryeos_engine::test_support::workflow_bundle_roots();
    let codex = ryeos_engine::test_support::workspace_root().join("bundles/codex");
    let mut roots = vec![core.clone()];
    roots.extend(workflow.iter().cloned());
    roots.push(codex);
    let trust = ryeos_engine::test_support::live_trust_store();
    let mut kind_roots = vec![core.join(".ryeos/node/engine/kinds")];
    kind_roots.extend(
        workflow
            .iter()
            .map(|root| root.join(".ryeos/node/engine/kinds")),
    );
    let kinds = ryeos_engine::kind_registry::KindRegistry::load_base(&kind_roots, &trust)?;
    let (parsers, _) = ryeos_engine::parsers::ParserRegistry::load_base(&roots, &trust, &kinds)?;
    let handlers = ryeos_engine::test_support::load_live_handler_registry();
    let dispatcher = ryeos_engine::parsers::ParserDispatcher::new(parsers, Arc::clone(&handlers));
    let composers = ryeos_engine::composers::ComposerRegistry::from_kinds(&kinds, &handlers)?;
    let registered = ["core", "knowledge", "directive", "graph", "codex"]
        .into_iter()
        .zip(roots.iter().cloned())
        .map(
            |(name, canonical_root)| ryeos_engine::item_resolution::RegisteredBundleRoot {
                owned_namespaces: Vec::new(),
                name: name.to_owned(),
                canonical_root,
            },
        )
        .collect();
    state.engine = Arc::new(
        ryeos_engine::engine::Engine::new(kinds, dispatcher, roots)
            .with_trust_store(trust.clone())
            .with_node_trust_store(trust)
            .with_composers(composers)
            .with_registered_bundle_roots(registered),
    );
    let admitted =
        admitted_worker_evidence::admit_worker(&state, "worker:codex/external-hosted-authoring")?;
    let signed = state.engine.with_checked_bundle_generation(|generation| {
        let resolution =
            generation.effective_resolution_output(ryeos_engine::engine::EffectiveItemRequest {
                logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                    ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
                ),
                item_ref: ryeos_engine::canonical_ref::CanonicalRef::parse(
                    "worker:codex/external-hosted-authoring",
                )?,
                expected_kind: Some("worker".into()),
                project_root: None,
                subject_resolution_authority:
                    ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            })?;
        Ok::<_, anyhow::Error>((
            generation.request_engine_generation_identity().to_owned(),
            resolution
                .effective_definition_digest()?
                .as_str()
                .to_owned(),
        ))
    })?;
    ensure!(
        admitted.bundle_generation_identity == signed.0
            && admitted.signed_effective_definition_digest == signed.1
            && admitted.preselection_effective_definition_digest != signed.1,
        "signed Worker definition, captured source D0, or checked generation diverged"
    );
    Ok(admitted)
}

fn artifact(directory: &Path, name: &str) -> PathBuf {
    let path = directory.join(name);
    assert!(
        path.is_file(),
        "missing exact synthetic test artifact {}",
        path.display()
    );
    path
}

fn ordinary_observation_diagnostic(
    elapsed_ms: u128,
    daemon_before_drop: &str,
    error: &anyhow::Error,
) -> String {
    // Include every cause, subject to an explicit diagnostic bound; never
    // inspect request bodies, channel capabilities or provider credentials.
    let details = format!("daemon_before_drop={daemon_before_drop}; error_chain={error:#}");
    let mut chars = details.chars();
    let bounded: String = chars.by_ref().take(8192).collect();
    let suffix = if chars.next().is_some() {
        " [diagnostic truncated]"
    } else {
        ""
    };
    format!(
        "ordinary execution observation failed after {elapsed_ms}ms; {bounded}{suffix}; do not relaunch"
    )
}

#[test]
fn ordinary_observation_diagnostic_preserves_exit_elapsed_and_causes() {
    let error = anyhow::anyhow!("connection closed before message completed")
        .context("HTTP execute request failed");
    let diagnostic = ordinary_observation_diagnostic(60001, "exited (signal: 9)", &error);
    assert!(diagnostic.contains("after 60001ms"));
    assert!(diagnostic.contains("daemon_before_drop=exited (signal: 9)"));
    assert!(diagnostic.contains(
        "error_chain=HTTP execute request failed: connection closed before message completed"
    ));
    assert!(diagnostic.ends_with("do not relaunch"));
}

#[test]
fn ordinary_observation_diagnostic_bounds_multibyte_error_text() {
    let error = anyhow::anyhow!("{}", "界".repeat(9000));
    let diagnostic = ordinary_observation_diagnostic(1, "running at observation", &error);
    assert!(diagnostic.contains("daemon_before_drop=running at observation"));
    assert!(diagnostic.contains("[diagnostic truncated]"));
    assert!(diagnostic.chars().count() < 8400);
    assert!(diagnostic.len() < 4 * 8400);
}

/// Fixture-only outer TLS termination for DaemonHarness's HTTP listener. The
/// relay transports exact channel bodies to the real daemon routes; it cannot
/// mint occurrence authentication, Ready, Release or journal observations.
/// This does not qualify production listener/TLS or native guest isolation.
struct OrdinaryControllerRelay(tokio::task::JoinHandle<anyhow::Result<()>>);

impl Drop for OrdinaryControllerRelay {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl OrdinaryControllerRelay {
    fn start(
        listener: tokio::net::TcpListener,
        upstream: std::net::SocketAddr,
    ) -> anyhow::Result<Self> {
        use ryeos_external_candidate_supervisor::test_support::{
            TEST_SERVER_DER_BASE64, TEST_SERVER_KEY_DER_BASE64,
        };
        anyhow::ensure!(
            upstream.ip().is_loopback(),
            "relay upstream must be loopback"
        );
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(
                STANDARD.decode(TEST_SERVER_DER_BASE64)?,
            )],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                STANDARD.decode(TEST_SERVER_KEY_DER_BASE64)?,
            )),
        )?;
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        Ok(Self(tokio::spawn(async move {
            // One bounded connection at a time; dropping the task drops the
            // listener and current connection, with no detached guest tasks.
            loop {
                let (stream, peer) = listener.accept().await?;
                anyhow::ensure!(peer.ip().is_loopback(), "nonlocal fixture client");
                let connection = tokio::time::timeout(std::time::Duration::from_secs(30), async {
                    let stream = acceptor.accept(stream).await?;
                    hyper::server::conn::http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(
                            hyper_util::rt::TokioIo::new(stream),
                            hyper::service::service_fn(move |request| {
                                ordinary_channel_relay(request, upstream)
                            }),
                        )
                        .await?;
                    Ok::<_, anyhow::Error>(())
                })
                .await;
                // A disconnected guest or a temporarily stopped upstream is
                // one failed observation, not loss of the listener. Never
                // resend its request: drop this connection and accept a new
                // independently authenticated exchange.
                match connection {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => eprintln!("fixture relay connection failed: {error}"),
                    Err(_) => eprintln!("fixture relay connection exceeded absolute deadline"),
                }
            }
        })))
    }
}

#[tokio::test]
async fn ordinary_relay_survives_disconnected_tls_client() -> anyhow::Result<()> {
    use ryeos_external_candidate_supervisor::test_support::TEST_CA_DER_BASE64;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let relay = OrdinaryControllerRelay::start(listener, upstream.local_addr()?)?;
    // EOF before TLS negotiation must discard only this connection.
    drop(tokio::net::TcpStream::connect(address).await?);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(
        STANDARD.decode(TEST_CA_DER_BASE64)?,
    ))?;
    let client = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client));
    let stream = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost")?,
                tokio::net::TcpStream::connect(address).await?,
            )
            .await
            .map_err(anyhow::Error::from)
    })
    .await
    .context("relay failed to accept a new TLS connection after EOF")??;
    assert!(!relay.0.is_finished());
    drop(stream);
    Ok(())
}

async fn ordinary_channel_relay(
    request: hyper::Request<hyper::body::Incoming>,
    upstream: std::net::SocketAddr,
) -> anyhow::Result<hyper::Response<http_body_util::Full<bytes::Bytes>>> {
    use http_body_util::BodyExt as _;
    use ryeos_state::external_execution::transport::{
        EXTERNAL_CHANNEL_ATTACH_PATH, EXTERNAL_CHANNEL_EXCHANGE_PATH,
    };
    anyhow::ensure!(
        request.method() == hyper::Method::POST
            && request.uri().query().is_none()
            && matches!(
                request.uri().path(),
                EXTERNAL_CHANNEL_ATTACH_PATH | EXTERNAL_CHANNEL_EXCHANGE_PATH
            ),
        "relay accepts only exact external channel POST routes"
    );
    let path = request.uri().path().to_owned();
    let body = http_body_util::Limited::new(request.into_body(), 2 * 1024 * 1024)
        .collect()
        .await
        .map_err(anyhow::Error::from_boxed)?
        .to_bytes();
    let stream = tokio::net::TcpStream::connect(upstream).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
    // The connection is polled inline with the request, so cancellation or
    // timeout cannot leave an orphan background HTTP driver.
    let exchange = async {
        let response = sender
            .send_request(
                hyper::Request::builder()
                    .method(hyper::Method::POST)
                    .uri(path)
                    .header(hyper::header::HOST, upstream.to_string())
                    .header(hyper::header::CONTENT_TYPE, "application/json")
                    .body(http_body_util::Full::new(body))?,
            )
            .await?;
        let status = response.status();
        let body = http_body_util::Limited::new(response.into_body(), 2 * 1024 * 1024)
            .collect()
            .await
            .map_err(anyhow::Error::from_boxed)?
            .to_bytes();
        Ok(hyper::Response::builder()
            .status(status)
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .body(http_body_util::Full::new(body))?)
    };
    tokio::pin!(exchange);
    tokio::select! {
        result = &mut exchange => result,
        result = connection => {
            result?;
            // A Connection: close response may complete its driver before
            // the already-buffered response body is polled by `exchange`.
            exchange.await
        }
    }
}

struct OrdinaryPublicFixture {
    harness: DaemonHarness,
    project: tempfile::TempDir,
    provider: tempfile::TempDir,
    relay: OrdinaryControllerRelay,
    snapshot_hash: String,
}

/// The name the ordinary consumer's checkout declares; its project identity
/// is this name under the owner the node resolves for the calling key.
const ORDINARY_PROJECT_NAME: &str = "ordinary-external-project";

async fn prepare_public_ordinary_fixture(recorded: bool) -> anyhow::Result<OrdinaryPublicFixture> {
    use ryeos_state::external_execution::transport::*;
    anyhow::ensure!(
        std::env::consts::OS == "linux" && std::env::consts::ARCH == "x86_64",
        "the retained syscall-only test ELF requires its exact Linux x86_64 target"
    );
    let directory = PathBuf::from(
        std::env::var_os("RYEOS_TEST_SYNTHETIC_BIN_DIR")
            .context("set RYEOS_TEST_SYNTHETIC_BIN_DIR to exact built fixture binaries")?,
    );
    let adapter = artifact(&directory, "ryeos-synthetic-external-lifecycle-adapter");
    let supervisor = artifact(&directory, "ryeos-synthetic-external-candidate-supervisor");
    let launcher = artifact(&directory, "ryeos-synthetic-external-candidate-launcher");
    let connector = artifact(&directory, "ryeos-synthetic-external-candidate-connector");
    let configuration = artifact(&directory, "ryeos-synthetic-codex-external-configuration");
    let artifacts = signed_bundle::SyntheticExternalArtifacts {
        adapter: &adapter,
        supervisor: &supervisor,
        launcher: &launcher,
        connector: &connector,
        configuration: &configuration,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let roots =
        vec![ryeos_external_candidate_supervisor::test_support::TEST_CA_DER_BASE64.to_owned()];
    let transport = ExternalControllerTransportContract {
        schema: 3,
        https_origin: format!("https://localhost:{}", listener.local_addr()?.port()),
        route_contract: EXTERNAL_CHANNEL_ROUTE_CONTRACT.into(),
        tls_root_bundle_digest: external_tls_root_bundle_digest(&roots)?,
        connect_timeout_ms: 1000,
        request_timeout_ms: 5000,
        maximum_response_bytes: 2 * 1024 * 1024,
        max_clock_skew_ms: None,
        network_inputs: ExternalNetworkInputPolicy {
            resolver: ExternalNetworkInputSelection {
                source: "/etc/resolv.conf".into(),
                max_bytes: 65536,
                required: true,
            },
            hosts: ExternalNetworkInputSelection {
                source: "/etc/hosts".into(),
                max_bytes: 65536,
                required: true,
            },
        },
    };
    let mut provider = tempfile::tempdir()?;
    provider.disable_cleanup(true);
    // The adapter requires an owner-private provider root. A generic temporary
    // directory inherits the harness's creation mask and is not that contract.
    let provider_parent = lillux::PinnedDirectory::open(provider.path())?
        .context("fixture provider parent is absent")?;
    let provider_root = provider_parent.create_child(std::ffi::OsStr::new("provider"), 0o700)?;
    provider_root.require_owner_private_directory()?;
    let provider_state_path = provider.path().join("provider");
    let credential = "ordinary-direct-disposable-fixture-only";
    let generation = lillux::sha256_hex(b"ordinary-direct-fixture-generation-v1");
    let (mut harness, fixture) = DaemonHarness::start_fast_with(|state, _user, fixture| {
        common::fast_fixture::register_workflow_bundles(state, fixture)?;
        ordinary_direct::install_before_start(state, fixture, &artifacts, ordinary_direct::EndpointInputs {
            transport: &transport, tls_roots_der_base64: &roots,
            credential_generation: &generation, credential_sha256: &lillux::sha256_hex(credential.as_bytes()),
            provider_state_root: &provider_state_path,
        })?;
        // Reuse normal signed node-config admission before the existing
        // test-only vault provisioner; no raw reserved vault key is authored.
        let trust = ryeos_engine::trust::TrustStore::load_node_registry(state)?;
        let loader = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader { app_root: state, trust_store: &trust };
        let table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
        let policy = ryeos_node_runtime::node_policy::load_snapshot(state, &trust, &table)?;
        let config = ryeos_app::node_config::loader::NodeConfigLoader { app_root: state, trust_store: &trust }
            .load_full(&ryeos_app::node_config::NodeConfigTable::new(),
            &loader.load_bundle_section()?,
            policy.require::<ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority>()?,
            &table)?;
        anyhow::ensure!(
            config.external_execution.len() == 1,
            "expected one installed fixture binding, found {}: {:?}",
            config.external_execution.len(),
            config.external_execution.iter().map(|binding| format!("{binding:?}").chars().take(200).collect::<String>()).collect::<Vec<_>>()
        );
        ryeos_app::node_config::sections::external_execution::provision_installed_test_placement_credential(
            state, &config.external_execution[0], credential)
    }, |_| {}).await?;
    harness.retain_evidence_on_drop(true);
    let relay = OrdinaryControllerRelay::start(listener, harness.bind)?;
    let mut project = tempfile::tempdir()?;
    project.disable_cleanup(true);
    eprintln!(
        "ordinary external public fixture: node={}, project={}, provider={}",
        harness.state_path.display(),
        project.path().display(),
        provider_state_path.display()
    );
    let runtime = STANDARD.decode(
        include_str!("../../../../tests/e2e/environment-products/runtime-program.b64")
            .split_whitespace()
            .collect::<String>(),
    )?;
    ordinary_direct::write_producer(project.path(), &fixture, &runtime)?;
    let producer = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        run_retained_runtime_producer(&harness, project.path()),
    )
    .await
    .context("producer timed out; retain exact state without relaunch")??;
    let captured = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        capture_retained_runtime(&harness, &producer),
    )
    .await
    .context("capture observation timed out; retain exact producer")??;
    eprintln!(
        "ordinary external producer={}, witness={}",
        producer.thread_id, captured["witness_hash"]
    );
    let evidence: ProductCaptureEvidence = serde_json::from_value(captured["evidence"].clone())?;
    anyhow::ensure!(
        evidence.chain_root_id == producer.chain_root_id
            && evidence.thread_id == producer.thread_id,
        "capture changed the authoritative producer coordinates"
    );
    if recorded {
        ordinary_direct::write_recorded_consumer(project.path(), &fixture, &evidence)?;
    } else {
        ordinary_direct::write_consumer(project.path(), &fixture, &evidence)?;
    }
    // Product capture retains bytes, not consumer authority. Capture the new
    // signed consumer once through the ordinary snapshot Tool, which makes it
    // the caller's current head for the project the checkout names, then
    // explicitly import/bind the original witness to that project.
    std::fs::write(
        project.path().join(".ryeos/manifest.yaml"),
        format!("name: {ORDINARY_PROJECT_NAME}\n"),
    )?;
    let (snapshot_status, snapshot_response) = tokio::time::timeout(
        std::time::Duration::from_secs(150),
        harness.post_json("/execute", json!({
            "item_ref":"tool:core/snapshot-create", "ref_bindings":{},
            "project_path":project.path(),
            "parameters":{"project_path":project.path(),
                "message":"ordinary external consumer with captured runtime", "allow_empty":true},
            "execution_policy":ExecutionPolicy::local_live(ExecutionResponse::Wait)
                .exclude_operator_vault(),
        })),
    ).await.context("consumer snapshot observation timed out; do not relaunch")??;
    anyhow::ensure!(
        snapshot_status.is_success()
            && snapshot_response.pointer("/thread/status") == Some(&json!("completed")),
        "consumer snapshot did not complete: {snapshot_status}: {snapshot_response}"
    );
    let snapshot = snapshot_response
        .pointer("/result/result")
        .context("snapshot-create terminal payload")?;
    anyhow::ensure!(
        snapshot["kind"] == "snapshot_create"
            && snapshot["created"] == true
            && snapshot["project_path"] == json!(project.path())
            && snapshot["snapshot_hash"] == snapshot["head_snapshot_hash"],
        "snapshot-create returned an unexpected capture: {snapshot}"
    );
    let snapshot_hash = snapshot["snapshot_hash"]
        .as_str()
        .context("exact consumer snapshot")?;
    anyhow::ensure!(
        lillux::valid_hash(snapshot_hash),
        "invalid public snapshot hash"
    );
    let imported = production_service(
        &harness,
        "service:external-content/import",
        json!({
            "source":"retained_product", "witness_hash":captured["witness_hash"],
            "witness_source":{"kind":"local_capture"},
            "maximum_bytes":evidence.declaration.bounds.maximum_total_bytes,
        }),
    )
    .await?;
    assert_eq!(imported["manifest_hash"], evidence.manifest_hash);
    assert_eq!(imported["manifest_kind"], evidence.manifest_kind);
    assert_eq!(imported["entry_count"], evidence.entry_count);
    assert_eq!(imported["total_bytes"], evidence.total_bytes);
    let owner = production_service(&harness, "service:project/owner", json!({})).await?;
    let project_identity = format!(
        "{}/{ORDINARY_PROJECT_NAME}",
        owner["owner"]
            .as_str()
            .context("project/owner returned no owner")?
    );
    let bound = production_service(
        &harness,
        "service:external-content/bind",
        json!({
            "staging_id":imported["staging_id"], "request_digest":imported["request_digest"],
            "manifest_hash":imported["manifest_hash"], "consumer_kind":"project_product",
            "project_identity":project_identity,
        }),
    )
    .await?;
    assert_eq!(bound["manifest_hash"], evidence.manifest_hash);
    assert_eq!(bound["project_identity"], project_identity.as_str());
    eprintln!("ordinary consumer snapshot={snapshot_hash}, import={imported}, binding={bound}");
    Ok(OrdinaryPublicFixture {
        harness,
        project,
        provider,
        relay,
        snapshot_hash: snapshot_hash.to_owned(),
    })
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires current daemon/synthetic binaries and native guest isolation prerequisites"]
async fn public_ordinary_external_tool_uses_captured_runtime_and_authenticated_channel()
-> anyhow::Result<()> {
    let OrdinaryPublicFixture {
        mut harness,
        project,
        provider: _provider,
        relay: _relay,
        snapshot_hash,
    } = prepare_public_ordinary_fixture(false).await?;
    let snapshot_hash = snapshot_hash.as_str();
    let observation_timer = lillux::time::MonotonicTimer::start();
    let observed = tokio::time::timeout(
        std::time::Duration::from_secs(180),
        harness.post_json(
            "/execute",
            ordinary_direct::request(project.path(), snapshot_hash, ExecutionResponse::Wait)?,
        ),
    )
    .await;
    let (status, response) = match observed {
        Ok(Ok(response)) => response,
        failure => {
            let elapsed_ms = observation_timer.elapsed().as_millis();
            // Observe the existing harness-owned child before its Drop kills
            // it. This is diagnostic evidence, not a lifecycle operation or
            // permission to retry the possibly accepted execution.
            let daemon_before_drop = match harness.child.try_wait() {
                Ok(Some(status)) => format!("exited ({status})"),
                Ok(None) => "running at observation".to_owned(),
                Err(error) => format!("exit observation failed ({error})"),
            };
            let error = match failure {
                Ok(Err(error)) => error,
                Err(error) => {
                    anyhow::Error::new(error).context("ordinary execution observation timed out")
                }
                Ok(Ok(_)) => unreachable!("successful response handled above"),
            };
            anyhow::bail!(ordinary_observation_diagnostic(
                elapsed_ms,
                &daemon_before_drop,
                &error,
            ));
        }
    };
    eprintln!("ordinary external public response: {status}: {response}");
    anyhow::ensure!(status.is_success(), "ordinary admission failed: {response}");
    anyhow::ensure!(
        response.pointer("/thread/status") == Some(&json!("completed"))
            && response.pointer("/result/outcome_code") == Some(&json!("exit:0"))
            && response.pointer("/result/error") == Some(&Value::Null),
        "ordinary execution did not complete: {response}"
    );
    let authority: ryeos_state::objects::ExecutionProjectAuthority =
        serde_json::from_value(response["thread"]["project_authority"].clone())?;
    let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
        base_snapshot_hash,
        ..
    } = authority
    else {
        anyhow::bail!("ordinary external consumer lost its pinned generation")
    };
    assert_eq!(base_snapshot_hash, snapshot_hash);
    anyhow::ensure!(
        response
            .pointer("/result/result")
            .is_some_and(|output| output.to_string().contains("selected-runtime-program-v1")),
        "actual target output missing"
    );
    ordinary_evidence::verify(
        &harness.state_path,
        &response["thread"],
        &response["result"]["result"],
        &response["result"]["artifacts"],
        snapshot_hash,
    )?;
    Ok(())
}

fn ordinary_linked_children(state: &Path, root: &str) -> Vec<String> {
    // Exact-parent authoritative launch links, not thread-list discovery,
    // read from the stopped node's Runtime store through the native test gate.
    ryeos_app::test_support::read_existing_runtime(
        &state.join(".ryeos/state/runtime.sqlite3"),
        |connection| {
            let mut statement = connection.prepare(
                "SELECT child_thread_id FROM thread_child_link WHERE parent_thread_id=?1 ORDER BY child_thread_id",
            )?;
            Ok(statement
                .query_map([root], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        },
    )
}

/// Read the daemon's one-shot scoped-producer testimony for an exact accepted
/// verifier root, read from the Runtime store through the native test gate
/// once the attempt has reached its terminal retired phase. This is an
/// operational assertion for the real-daemon fixture, not a substitute for the
/// verifier's independent semantic claims.
#[cfg(all(unix, feature = "handoff-test-support"))]
fn exact_scoped_producer_observation(state: &Path, root: &str) -> anyhow::Result<Value> {
    use anyhow::{Context as _, ensure};

    let rows = ryeos_app::test_support::read_existing_runtime(
        &state.join(".ryeos/state/runtime.sqlite3"),
        |connection| {
            let mut statement = connection.prepare(
                "SELECT attempt_id, recipe_digest, recipe_generation, scenario_digest, \
                 natural_empty_receipt_digest, observation_object_hash, phase, mount_preparation_evidence, \
                 recovery_death_evidence_digest, retirement_evidence_digest \
                 FROM scoped_child_attempt WHERE owner_thread_id=?1",
            )?;
            Ok(statement
                .query_map([root], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, Option<String>>(9)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        },
    );
    ensure!(
        rows.len() == 1,
        "expected exactly one scoped attempt for root {root}"
    );
    let (
        attempt,
        recipe,
        generation,
        scenario,
        receipt,
        object,
        phase,
        mount_evidence,
        death_evidence,
        retirement_evidence,
    ) = &rows[0];
    ensure!(
        phase == "retired"
            && death_evidence.as_deref().is_some_and(lillux::valid_hash)
            && retirement_evidence
                .as_deref()
                .is_some_and(lillux::valid_hash),
        "scoped producer has not proved exact scope death and retirement"
    );
    let receipt = receipt
        .as_deref()
        .context("missing natural-empty receipt")?;
    let object = object
        .as_deref()
        .context("missing scoped observation object")?;
    let mount_evidence: Value = serde_json::from_str(
        mount_evidence
            .as_deref()
            .context("missing retained mount preparation")?,
    )?;
    let cas = lillux::CasStore::new(state.join(".ryeos/state/objects"));
    let observation = cas
        .get_object(object)?
        .context("retained scoped observation absent")?;
    ensure!(
        observation["schema"] == "ryeos.scoped_producer_observation.v7"
            && observation["attempt_id"] == *attempt
            && observation["recipe_digest"] == *recipe
            && observation["recipe_generation"] == *generation
            && observation["producer_source"]["recipe_digest"] == *recipe
            && observation["producer_source"]["bundle_generation_identity"] == *generation
            && observation["scenario_digest"] == *scenario
            && observation["natural_empty_receipt_digest"] == receipt,
        "scoped observation differs from exact journal attempt"
    );
    ensure!(
        mount_evidence["expected"]["mount_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
            && mount_evidence["expected"]["schema"] == mount_evidence["observed"]["schema"]
            && mount_evidence["expected"]["mount_count"]
                == mount_evidence["observed"]["mount_count"]
            && mount_evidence["expected"]["destination_access_sha256"]
                == mount_evidence["observed"]["destination_access_sha256"]
            && mount_evidence["observed"]["owned_child_pid"]
                == observation["process_identity"]["target_pid"]
            && observation["applied_launch"]["post_release_mount_view"]
                == mount_evidence["expected"]
            && observation["prepared_immutable_sha256"]
                == mount_evidence["prepared_immutable_sha256"]
            && observation["prepared_directory_sources"]
                == mount_evidence["prepared_directory_sources"],
        "scoped observation mount echo differs from exact retained held preparation"
    );
    ensure!(
        observation["subprocess_success"] == true
            && observation["producer_exit_clean"] == true
            && observation["timed_out"] == false
            && observation["stdout_truncated"] == false
            && observation["stderr_truncated"] == false
            && observation["output_limit_exceeded"].is_null()
            && observation["launcher_refusal"].is_null(),
        "scoped producer did not complete fault-free"
    );
    Ok(observation)
}

#[cfg(all(unix, feature = "handoff-test-support"))]
fn install_signed_independent_verifier_fixture(
    state: &Path,
    keys: &common::fast_fixture::FastFixture,
    scenario: &independent_verifier_scenario::IndependentVerifierScenario,
    verifier_bytes: &[u8],
    reserved_resume_race: bool,
) -> anyhow::Result<()> {
    use anyhow::{Context as _, ensure};

    ensure!(!verifier_bytes.is_empty(), "verifier executable is empty");
    let bundle_name = "codex-runtime-fixture";
    let bundle = state.join(bundle_name);
    ensure!(
        !bundle.exists(),
        "independent verifier bundle already exists"
    );
    let binary = common::fast_fixture::install_signed_bundle_binary(
        &bundle,
        independent_verifier_scenario::VERIFIER_BIN,
        verifier_bytes,
        &keys.publisher,
    )?;
    ensure!(
        binary.ends_with("/codex-runtime-verifier"),
        "installed verifier binary changed coordinate"
    );
    let signed_sources = if reserved_resume_race {
        scenario.signed_sources_for_reserved_resume_race(
            &keys.publisher,
            common::fast_fixture::FAST_FIXTURE_TIME,
        )?
    } else {
        scenario.signed_sources(&keys.publisher, common::fast_fixture::FAST_FIXTURE_TIME)?
    };
    for (relative, signed) in signed_sources {
        let target = bundle.join(relative);
        std::fs::create_dir_all(target.parent().context("signed source has no parent")?)?;
        std::fs::write(target, signed)?;
    }
    let manifest = "name: codex-runtime-fixture\nversion: 1.0.0\ndescription: Exact signed Codex app-server verifier fixture\nprovides_kinds: []\nrequires_kinds: [tool, config]\nuses_kinds: []\n";
    std::fs::write(
        bundle.join(".ryeos/manifest.yaml"),
        lillux::signature::sign_content_at(
            manifest,
            &keys.publisher,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )?;
    common::fast_fixture::register_presigned_fixture_bundle(state, bundle_name, &bundle, keys)
}

#[cfg(all(unix, feature = "handoff-test-support"))]
fn admit_independent_verifier_input_root(
    state: &Path,
    keys: &common::fast_fixture::FastFixture,
    input_root: &Path,
) -> anyhow::Result<()> {
    use anyhow::{Context as _, ensure};
    use ryeos_node_runtime::node_policy::sections::external_content::{
        ExternalContentImportPolicyRecord, ExternalContentImportRoot,
    };

    ensure!(
        input_root.is_absolute(),
        "verifier input root must be absolute"
    );
    let root = lillux::PinnedDirectory::open(input_root)?
        .context("exact independent verifier input root absent")?;
    let root_identity = root.identity()?;
    let path = state.join(".ryeos/node/policies/external_content.yaml");
    let source = std::fs::read_to_string(&path)?;
    let mut policy: ExternalContentImportPolicyRecord =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&source))?;
    ensure!(
        policy
            .roots
            .keys()
            .all(|id| id == codex_runtime_producer::IMPORT_ROOT),
        "fixture has unrelated ambient import roots"
    );
    ensure!(
        policy.limits.max_file_bytes >= 268_435_456 && policy.limits.max_total_bytes >= 268_435_456,
        "current import policy cannot admit the bounded Codex executable"
    );
    policy.roots.insert(
        "independent-verifier-inputs".into(),
        ExternalContentImportRoot {
            path: input_root.to_path_buf(),
            root_identity,
            in_place: None,
        },
    );
    policy.validate()?;
    std::fs::write(
        path,
        lillux::signature::sign_content_at(
            &serde_yaml::to_string(&policy)?,
            &keys.node,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )?;
    Ok(())
}

#[cfg(all(unix, feature = "handoff-test-support"))]
async fn import_independent_verifier_tree(
    harness: &impl QualificationEndpoint,
    member: &str,
    storage: &str,
    maximum_bytes: u64,
) -> anyhow::Result<Value> {
    use anyhow::{Context as _, ensure};

    ensure!(
        matches!(
            member,
            "subject" | "controller" | "tools" | "configurations"
        ) && matches!(storage, "content" | "large_content")
            && maximum_bytes > 0,
        "unknown verifier import request"
    );
    let imported = production_service(
        harness,
        "service:external-content/import",
        json!({
            "source":"filesystem", "root":"independent-verifier-inputs",
            "path":member, "shape":"tree", "storage":storage,
            "maximum_bytes":maximum_bytes,
        }),
    )
    .await?;
    let manifest = imported["manifest_hash"]
        .as_str()
        .context("verifier import has no manifest hash")?;
    ensure!(
        lillux::valid_hash(manifest)
            && imported["entry_count"].as_u64().is_some_and(|n| n > 0)
            && imported["total_bytes"]
                .as_u64()
                .is_some_and(|n| n <= maximum_bytes),
        "verifier import returned an invalid exact tree"
    );
    Ok(imported)
}

/// The public service, not fixture-side hashing, produces the four identities
/// that can subsequently be committed into the signed verifier scenario.
#[cfg(all(unix, feature = "handoff-test-support"))]
async fn import_independent_verifier_trees(
    harness: &impl QualificationEndpoint,
) -> anyhow::Result<[Value; 4]> {
    let mut imports = Vec::with_capacity(4);
    for (member, storage, limit) in [
        ("subject", "large_content", 268_435_456),
        ("controller", "content", 64 * 1024 * 1024),
        ("tools", "content", 64 * 1024 * 1024),
        ("configurations", "content", 1024 * 1024),
    ] {
        imports.push(import_independent_verifier_tree(harness, member, storage, limit).await?);
    }
    Ok(imports.try_into().expect("four fixed verifier imports"))
}

fn require_independent_verifier_imports_match_scenario(
    imports: &[Value; 4],
    scenario: &independent_verifier_scenario::IndependentVerifierScenario,
) -> anyhow::Result<()> {
    use anyhow::ensure;

    for ((member, imported), expected) in ["subject", "controller", "tools", "configurations"]
        .into_iter()
        .zip(imports)
        .zip([
            &scenario.subject_manifest_hash,
            &scenario.controller_manifest_hash,
            &scenario.tools_manifest_hash,
            &scenario.configurations_manifest_hash,
        ])
    {
        ensure!(
            imported["manifest_hash"] == expected.as_str(),
            "public {member} import differs from the signed direct scenario"
        );
    }
    Ok(())
}

#[cfg(all(unix, feature = "handoff-test-support"))]
async fn bind_independent_verifier_tree(
    harness: &impl QualificationEndpoint,
    imported: &Value,
    expected_publisher: &str,
) -> anyhow::Result<Value> {
    use anyhow::ensure;

    let bound = production_service(
        harness,
        "service:external-content/bind",
        json!({
            "staging_id":imported["staging_id"],
            "request_digest":imported["request_digest"],
            "manifest_hash":imported["manifest_hash"],
            "consumer_ref":independent_verifier_scenario::TOOL_REF,
            "consumer_kind":"installed_bundle",
        }),
    )
    .await?;
    ensure!(
        bound["manifest_hash"] == imported["manifest_hash"]
            && bound["consumer_ref"] == independent_verifier_scenario::TOOL_REF
            && bound["publisher_fingerprint"] == expected_publisher,
        "verifier tree binding changed its signed consumer or manifest"
    );
    Ok(bound)
}

#[cfg(all(unix, feature = "handoff-test-support"))]
fn stage_independent_verifier_inputs(
    configuration: &ryeos_codex_runtime_verifier::ExactScenario,
) -> anyhow::Result<(
    tempfile::TempDir,
    admitted_worker_evidence::AdmittedWorkerEvidence,
)> {
    use anyhow::{Context as _, ensure};

    let root = tempfile::tempdir()?;
    for member in [
        "subject/bin",
        "controller/bin",
        "tools/bin",
        "configurations",
    ] {
        std::fs::create_dir_all(root.path().join(member))?;
    }
    let link_binary = |variable: &str,
                       relative: &str,
                       limit: u64,
                       expected_hash: Option<&str>|
     -> anyhow::Result<()> {
        let source = PathBuf::from(
            std::env::var_os(variable).with_context(|| format!("{variable} is required"))?,
        );
        ensure!(source.is_absolute(), "{variable} must be absolute");
        let pinned = lillux::secure_fs::open_pinned_regular_file_no_follow(&source)?;
        let observation = pinned.observation()?;
        ensure!(
            (1..=limit).contains(&observation.size()) && pinned.permission_mode()? == 0o755,
            "{variable} changed executable shape"
        );
        if let Some(expected) = expected_hash {
            ensure!(
                pinned.digest_stable_exact(&observation)? == expected,
                "{variable} differs from the signed scenario"
            );
        }
        let destination = root.path().join(relative);
        // The opt-in fixture lives on the same filesystem as its retained
        // source binaries. Fail rather than silently duplicating a large
        // executable when the exact hard-link boundary is unavailable.
        std::fs::hard_link(&source, &destination)
            .with_context(|| format!("hard-link exact {variable} into fixture"))?;
        Ok(())
    };
    link_binary(
        "RYEOS_TEST_CODEX_0147_BIN",
        "subject/bin/codex",
        268_435_456,
        Some(&configuration.codex_sha256),
    )?;
    link_binary(
        "RYEOS_TEST_ROUTED_GUEST_BIN",
        "controller/bin/ryeos-synthetic-routed-guest",
        64 * 1024 * 1024,
        Some(&configuration.relay_sha256),
    )?;
    link_binary(
        "RYEOS_TEST_ZSH_BIN",
        "tools/bin/zsh",
        64 * 1024 * 1024,
        Some("6f505dbe067690d648c618c62d6d0a31fce71f28c801789376a828274d34e8b2"),
    )?;
    link_binary(
        "RYEOS_TEST_RG_BIN",
        "tools/bin/rg",
        64 * 1024 * 1024,
        Some("e62198eb19b136b88c330af83647b5a962cb99b6b1f066758568f12de1974849"),
    )?;
    let scripted =
        ryeos_codex_runtime_verifier::expected_scripted_baseline(&configuration.responses_origin);
    ensure!(
        lillux::sha256_hex(scripted.as_bytes()) == configuration.scripted_baseline_sha256,
        "credential-free scripted baseline differs from authored configuration"
    );
    let template = ryeos_codex_runtime_verifier::staging::COMMAND_ENVIRONMENT_TEMPLATE;
    ensure!(
        lillux::sha256_hex(template.as_bytes())
            == configuration.command_environment_template_sha256,
        "command environment template differs from authored configuration"
    );
    let admitted = admit_signed_codex_worker()?;
    let profile = lillux::canonical_json(&admitted.profile.contract)?.into_bytes();
    ensure!(
        profile.len() <= 64 * 1024,
        "admitted profile exceeds fixture bound"
    );
    let parsed = &admitted.profile.contract;
    ensure!(
        parsed["external_candidate"] == serde_json::to_value(&configuration.requirement)?
            && parsed["transport"] == "stdio_jsonrpc"
            && parsed["workload_client"].is_null()
            && parsed["workload_realization_id"] == "codex",
        "authored configuration differs from signed Codex Worker profile"
    );
    let configurations = root.path().join("configurations");
    std::fs::write(configurations.join("scripted.config.toml"), scripted)?;
    std::fs::write(configurations.join("environments.toml.template"), template)?;
    std::fs::write(configurations.join("admitted-profile.json"), &profile)?;
    Ok((root, admitted))
}

/// Credential-free local diagnostic only. The realization tuple from the
/// sample fixture is not a production Worker closure, so this cannot issue
/// qualification claims even if the scoped Codex conversation succeeds.
fn native_unsigned_direct_configuration(
    fixture: ryeos_codex_runtime_verifier::GuestCommandFixture,
) -> anyhow::Result<ryeos_codex_runtime_verifier::ExactScenario> {
    use anyhow::Context as _;
    use ryeos_codex_runtime_verifier::GuestCommandFixture;

    let seed = independent_verifier_scenario::tests::scenario_for_fixture(fixture);
    let mut value = serde_json::to_value(seed)?;
    value
        .as_object_mut()
        .context("direct fixture seed is not an object")?
        .remove("qualification_use");
    for key in [
        "subject_manifest_hash",
        "controller_manifest_hash",
        "tools_manifest_hash",
        "configurations_manifest_hash",
    ] {
        value[key] = json!("0".repeat(64));
    }
    value["expected_producer_recipe"]["executable_source"]["manifest_hash"] = json!("0".repeat(64));
    let origin = value["responses_origin"]
        .as_str()
        .context("direct fixture has no scripted origin")?;
    let scripted = ryeos_codex_runtime_verifier::expected_scripted_baseline(origin);
    value["scripted_baseline_sha256"] = json!(lillux::sha256_hex(scripted.as_bytes()));
    value["expected_producer_recipe"]["prepared_immutable_files"][0]["expected_sha256"] =
        value["scripted_baseline_sha256"].clone();
    value["command_environment_template_sha256"] = json!(lillux::sha256_hex(
        ryeos_codex_runtime_verifier::staging::COMMAND_ENVIRONMENT_TEMPLATE.as_bytes()
    ));
    value["codex_sha256"] =
        json!("cb0a15567e9a60a5820d54b0f6ae86d504dc3805c1eab21a47f70e3eb7b73a40");
    value["relay_sha256"] =
        json!("1d87b372e94b25c06d009c0f7e34f467e83be6b7bb4790f9e9fea865003141de");
    value["expected_producer_recipe"]["executable_source"]["executable_sha256"] =
        value["codex_sha256"].clone();
    value["expected_command_output"] = json!(concat!(
        "/workspace\n",
        "ripgrep 15.2.0 (rev e89fff89ac)\n\n",
        "features:+pcre2\n",
        "simd(compile):+SSE2,-SSSE3,-AVX2\n",
        "simd(runtime):+SSE2,+SSSE3,+AVX2\n\n",
        "PCRE2 10.45 is available (JIT is available)\n"
    ));
    if fixture == GuestCommandFixture::WorkspaceRgVersionRequireAbsentCandidate {
        let output = value["expected_command_output"].as_str().unwrap();
        value["expected_command_output"] = json!(format!("{output}candidate-absent\n"));
    }
    Ok(serde_json::from_value(value)?)
}

#[test]
fn native_direct_configuration_is_unbound_and_credential_free() -> anyhow::Result<()> {
    use ryeos_codex_runtime_verifier::GuestCommandFixture;

    for fixture in [
        GuestCommandFixture::WorkspaceRgVersion,
        GuestCommandFixture::WorkspaceRgVersionRequireAbsentCandidate,
    ] {
        let configuration = native_unsigned_direct_configuration(fixture)?;
        let value = serde_json::to_value(&configuration)?;
        anyhow::ensure!(
            configuration.subject_manifest_hash == "0".repeat(64)
                && configuration.controller_manifest_hash == "0".repeat(64)
                && configuration.tools_manifest_hash == "0".repeat(64)
                && configuration.configurations_manifest_hash == "0".repeat(64)
                && value["expected_producer_recipe"]["executable_source"]["manifest_hash"]
                    == "0".repeat(64)
                && value["expected_producer_recipe"]["executable_source"]["executable_sha256"]
                    == configuration.codex_sha256
                && configuration.responses_origin == "http://127.0.0.1:18765"
                && configuration.profile.command_fixture == fixture
                && configuration
                    .expected_command_output
                    .ends_with("candidate-absent\n")
                    == (fixture == GuestCommandFixture::WorkspaceRgVersionRequireAbsentCandidate)
                && !serde_json::to_string(&value)?.contains("api_key"),
            "native diagnostic configuration unexpectedly carries authority or a bound import"
        );
    }
    Ok(())
}

fn author_independent_verifier_scenario(
    mut configuration: ryeos_codex_runtime_verifier::ExactScenario,
    imports: &[Value; 4],
    admitted: &admitted_worker_evidence::AdmittedWorkerEvidence,
) -> anyhow::Result<independent_verifier_scenario::IndependentVerifierScenario> {
    use anyhow::{Context as _, ensure};

    // This fixes the test fixture's signed coordinates; it does not qualify
    // the configured execution environment as a production Worker closure.
    // The verifier must keep refusing claims until that independent join is
    // proven alongside the effective native runtime and settlement evidence.
    let placeholder = "0".repeat(64);
    ensure!(
        [
            &configuration.subject_manifest_hash,
            &configuration.controller_manifest_hash,
            &configuration.tools_manifest_hash,
            &configuration.configurations_manifest_hash,
        ]
        .into_iter()
        .all(|hash| hash == &placeholder),
        "unsigned direct configuration must leave import identities unbound"
    );
    let hashes = imports
        .iter()
        .map(|imported| {
            imported["manifest_hash"]
                .as_str()
                .filter(|hash| lillux::valid_hash(hash))
                .map(str::to_owned)
                .context("public verifier import omitted a valid manifest identity")
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    configuration.subject_manifest_hash = hashes[0].clone();
    configuration.controller_manifest_hash = hashes[1].clone();
    configuration.tools_manifest_hash = hashes[2].clone();
    configuration.configurations_manifest_hash = hashes[3].clone();
    let mut realizations = configuration
        .execution_environment
        .realizations
        .to_value()?;
    let entries = realizations
        .as_array_mut()
        .context("typed direct realizations are not an array")?;
    for (id, imported) in [
        ("authoring-tools", &imports[2]),
        ("guest-runtime", &imports[0]),
    ] {
        let entry = entries
            .iter_mut()
            .find(|entry| entry["id"] == id)
            .with_context(|| format!("typed direct realizations omit {id}"))?;
        entry["manifest_hash"] = imported["manifest_hash"].clone();
        entry["entry_count"] = imported["entry_count"].clone();
        entry["total_bytes"] = imported["total_bytes"].clone();
    }
    configuration.execution_environment.realizations =
        ryeos_state::objects::ExternalContentRealizationSet::from_value(&realizations)?;
    let mut recipe = serde_json::to_value(&configuration.expected_producer_recipe)?;
    let origin_address = configuration
        .responses_origin
        .strip_prefix("http://")
        .context("direct scripted origin must be HTTP")?;
    ensure!(
        recipe["executable_source"]["kind"] == "admitted_realization_member"
            && recipe["executable_source"]["realization_id"] == "subject"
            && recipe["executable_source"]["relative_path"] == "bin/codex"
            && recipe["executable_source"]["executable_sha256"] == configuration.codex_sha256
            && recipe["loopback_ingress"]["address"] == origin_address,
        "unsigned direct recipe differs from staged Codex or scripted provider route"
    );
    let source_hash = recipe
        .pointer_mut("/executable_source/manifest_hash")
        .context("direct producer recipe has no executable manifest field")?;
    ensure!(
        *source_hash == placeholder,
        "unsigned direct producer recipe must leave executable import unbound"
    );
    *source_hash = json!(&configuration.subject_manifest_hash);
    configuration.expected_producer_recipe =
        ryeos_state::external_content::products::producer_recipe::ProductProducerRecipe::from_value(
            recipe,
        )?;
    let scenario =
        independent_verifier_scenario::IndependentVerifierScenario::from_admitted_inputs(
            configuration,
            &admitted.profile,
            &admitted.source,
        )?;
    require_independent_verifier_imports_match_scenario(imports, &scenario)?;
    Ok(scenario)
}

#[cfg(all(unix, feature = "handoff-test-support"))]
async fn author_independent_verifier_scenario_from_public_import(
    input_root: &Path,
    configuration: ryeos_codex_runtime_verifier::ExactScenario,
    admitted: &admitted_worker_evidence::AdmittedWorkerEvidence,
) -> anyhow::Result<independent_verifier_scenario::IndependentVerifierScenario> {
    let (mut authoring_node, _) = DaemonHarness::start_fast_with(
        |state, _, fixture| {
            common::fast_fixture::register_workflow_bundles(state, fixture)?;
            admit_independent_verifier_input_root(state, fixture, input_root)
        },
        |_| {},
    )
    .await?;
    let imports = import_independent_verifier_trees(&authoring_node).await?;
    let scenario = author_independent_verifier_scenario(configuration, &imports, admitted)?;
    authoring_node.kill_daemon().await?;
    Ok(scenario)
}

#[test]
fn direct_scenario_authors_import_identities_after_signed_worker_admission() -> anyhow::Result<()> {
    let seed = independent_verifier_scenario::tests::scenario();
    let mut configuration = serde_json::to_value(&seed)?;
    configuration
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("test scenario has no configuration object"))?
        .remove("qualification_use");
    for key in [
        "subject_manifest_hash",
        "controller_manifest_hash",
        "tools_manifest_hash",
        "configurations_manifest_hash",
    ] {
        configuration[key] = json!("0".repeat(64));
    }
    configuration["expected_producer_recipe"]["executable_source"]["manifest_hash"] =
        json!("0".repeat(64));
    let configuration = serde_json::from_value(configuration)?;
    let imports = ["a", "b", "c", "d"].map(
        |digit| json!({"manifest_hash": digit.repeat(64), "entry_count": 2, "total_bytes": 2}),
    );
    let admitted = admit_signed_codex_worker()?;
    let authored = author_independent_verifier_scenario(configuration, &imports, &admitted)?;
    let tools = authored
        .execution_environment
        .realizations
        .iter()
        .find(|entry| entry.id == "authoring-tools");
    let product = authored
        .execution_environment
        .realizations
        .iter()
        .find(|entry| entry.id == "guest-runtime");
    anyhow::ensure!(
        authored.subject_manifest_hash == "a".repeat(64)
            && authored.controller_manifest_hash == "b".repeat(64)
            && authored.tools_manifest_hash == "c".repeat(64)
            && authored.configurations_manifest_hash == "d".repeat(64)
            && authored.qualification_use.profile_hash == admitted.profile.profile_hash
            && authored.qualification_use.source_binding_hash == admitted.source.binding_hash
            && tools.is_some_and(|entry| entry.manifest_hash == "c".repeat(64))
            && product.is_some_and(|entry| entry.manifest_hash == "a".repeat(64)),
        "direct scenario did not bind public imports and signed Worker admission"
    );
    Ok(())
}

#[cfg(all(unix, feature = "handoff-test-support"))]
async fn capture_codex_subject_for_verifier(
    harness: &impl QualificationEndpoint,
    inputs: &codex_runtime_producer::ProductionInputs,
) -> anyhow::Result<Value> {
    use anyhow::{Context as _, ensure};

    let imported = production_service(
        harness,
        "service:external-content/import",
        json!({
            "source":"filesystem",
            "root":codex_runtime_producer::IMPORT_ROOT,
            "path":"codex",
            "shape":"file",
            "storage":"large_content",
            "maximum_bytes":inputs.maximum_bytes,
            "expected_file_sha256":inputs.file_sha256,
        }),
    )
    .await?;
    ensure!(
        imported["manifest_hash"] == inputs.input_manifest_hash,
        "Codex producer input import changed exact identity"
    );
    let bound = production_service(
        harness,
        "service:external-content/bind",
        json!({
            "staging_id":imported["staging_id"],
            "request_digest":imported["request_digest"],
            "manifest_hash":imported["manifest_hash"],
            "consumer_ref":codex_runtime_producer::CONSUMER_REF,
            "consumer_kind":"installed_bundle",
        }),
    )
    .await?;
    ensure!(
        bound["manifest_hash"] == imported["manifest_hash"],
        "Codex producer input binding changed identity"
    );

    let mut project = tempfile::tempdir()?;
    project.disable_cleanup(true);
    std::fs::create_dir(project.path().join(".ryeos"))?;
    let launch_id = format!("L-{:032x}", rand::random::<u128>());
    let (accepted, terminal) = direct_qualification_terminal_launch(
        harness,
        json!({
            "item_ref":codex_runtime_producer::PRODUCER_REF,
            "launch_id":launch_id,
            "ref_bindings":{},
            "project_path":project.path(),
            "parameters":{},
            "execution_policy":ExecutionPolicy::local_pinned_capture(ExecutionResponse::Accepted)
                .exclude_operator_vault(),
        }),
        &launch_id,
        std::time::Duration::from_secs(420),
    )
    .await?;
    ensure!(
        terminal.pointer("/thread/status") == Some(&json!("completed")),
        "Codex runtime product producer failed: {terminal}"
    );
    let root = accepted["thread_id"]
        .as_str()
        .context("Codex product root absent")?;
    let captured = production_service(
        harness,
        "service:external-content/capture-product",
        json!({
            "chain_root_id":root,
            "thread_id":root,
            "recipe_binding":"product_recipe",
            "product_name":"runtime",
        }),
    )
    .await?;
    ensure!(
        captured["state"] == "captured"
            && captured["witness_hash"]
                .as_str()
                .is_some_and(lillux::valid_hash),
        "Codex product capture did not return a node-signed witness: {captured}"
    );
    eprintln!(
        "direct verifier subject producer root={root} witness={}",
        captured["witness_hash"]
    );
    Ok(captured)
}

#[cfg(all(unix, feature = "handoff-test-support"))]
async fn direct_qualification_terminal_launch(
    harness: &impl QualificationEndpoint,
    request: Value,
    launch_id: &str,
    observation_timeout: std::time::Duration,
) -> anyhow::Result<(Value, Value)> {
    use anyhow::{Context as _, ensure};

    ensure!(
        (std::time::Duration::from_secs(1)..=std::time::Duration::from_secs(600))
            .contains(&observation_timeout),
        "direct diagnostic observation timeout outside bound"
    );
    let (status, accepted) = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        harness.post_json("/execute/launch", request),
    )
    .await
    .with_context(|| format!("launch acceptance timed out for {launch_id}; do not relaunch"))??;
    ensure!(
        status == reqwest::StatusCode::ACCEPTED && accepted["launch_id"] == launch_id,
        "direct diagnostic was not accepted exactly: {status}: {accepted}"
    );
    let root = accepted["thread_id"]
        .as_str()
        .context("accepted diagnostic root absent")?
        .to_owned();
    ryeos_runtime::validate_runtime_thread_id(&root).map_err(anyhow::Error::msg)?;
    let terminal = tokio::time::timeout(observation_timeout, async {
        loop {
            let detail =
                production_service(harness, "service:threads/get", json!({"thread_id":root}))
                    .await?;
            ensure!(
                detail.pointer("/thread/thread_id") == Some(&json!(root)),
                "direct diagnostic observation changed root identity"
            );
            let status = detail
                .pointer("/thread/status")
                .and_then(Value::as_str)
                .and_then(ryeos_state::objects::ThreadStatus::from_str_lossy)
                .context("direct diagnostic has no known thread status")?;
            if status.is_terminal() {
                return Ok::<_, anyhow::Error>(detail);
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .with_context(|| format!("exact root {root} observation timed out; do not relaunch"))??;
    ensure!(
        terminal.pointer("/thread/chain_root_id") == Some(&json!(root)),
        "direct diagnostic terminal changed its exact root"
    );
    Ok((accepted, terminal))
}

#[cfg(all(unix, feature = "handoff-test-support"))]
async fn prepare_signed_direct_qualification_fixture(
    fixture: ryeos_codex_runtime_verifier::GuestCommandFixture,
    reserved_resume_race: bool,
    gate_child: Option<lillux::InheritedDuplexChannelChildAuthority>,
) -> anyhow::Result<(
    DaemonHarness,
    independent_verifier_scenario::IndependentVerifierScenario,
    Value,
)> {
    use anyhow::{Context as _, ensure};

    let verifier_path = PathBuf::from(
        std::env::var_os("RYEOS_TEST_CODEX_RUNTIME_VERIFIER_BIN")
            .context("RYEOS_TEST_CODEX_RUNTIME_VERIFIER_BIN is required")?,
    );
    let configuration = native_unsigned_direct_configuration(fixture)?;
    let (input_root, admitted) = stage_independent_verifier_inputs(&configuration)?;
    let verifier_bytes =
        lillux::secure_fs::read_regular_file_bounded_no_follow(&verifier_path, 64 * 1024 * 1024)?;
    let producer_path = PathBuf::from(
        std::env::var_os("RYEOS_TEST_CODEX_GUEST_RUNTIME_PRODUCER")
            .context("RYEOS_TEST_CODEX_GUEST_RUNTIME_PRODUCER is required")?,
    );
    let producer_sha256 = std::env::var("RYEOS_TEST_CODEX_GUEST_RUNTIME_PRODUCER_SHA256")
        .context("RYEOS_TEST_CODEX_GUEST_RUNTIME_PRODUCER_SHA256 is required")?;
    let codex_path = PathBuf::from(
        std::env::var_os("RYEOS_TEST_CODEX_0147_BIN")
            .context("RYEOS_TEST_CODEX_0147_BIN is required")?,
    );
    let scenario = author_independent_verifier_scenario_from_public_import(
        input_root.path(),
        configuration,
        &admitted,
    )
    .await?;
    let mut producer_inputs = None;
    // This direct fast fixture has no protected host-runtime association.
    // Keep the exact signed setup and preflight, but a native positive run
    // needs a disposable host-backed harness before this test can pass.
    let (mut harness, keys) = DaemonHarness::start_fast_with(
        |state, _, fixture| {
            common::fast_fixture::register_workflow_bundles(state, fixture)?;
            // The exact Codex member exceeds the fast node's 64 MiB command
            // ceiling. Sign only this disposable fixture's bounded limits.
            let policy_path = state.join(".ryeos/node/policies/isolation.yaml");
            let raw = std::fs::read_to_string(&policy_path)?;
            let mut policy: Value =
                serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))?;
            ensure!(
                policy.pointer("/policy/limits/verified_artifact_file_bytes")
                    == Some(&json!(67_108_864))
                    && policy.pointer("/policy/limits/verified_artifact_total_bytes")
                        == Some(&json!(268_435_456)),
                "unexpected fast-node isolation resource baseline"
            );
            policy["policy"]["limits"]["verified_artifact_file_bytes"] = json!(268_435_456);
            policy["policy"]["limits"]["verified_artifact_total_bytes"] = json!(1_073_741_824);
            let isolation: ryeos_engine::isolation::IsolationPolicyDocument =
                serde_json::from_value(policy["policy"].clone())?;
            ryeos_engine::isolation::IsolationRuntime::validate_policy_document(&isolation)?;
            std::fs::write(
                &policy_path,
                lillux::signature::sign_content_at(
                    &serde_yaml::to_string(&policy)?,
                    &fixture.node,
                    "#",
                    None,
                    common::fast_fixture::FAST_FIXTURE_TIME,
                ),
            )?;
            producer_inputs = Some(codex_runtime_producer::prepare(
                &common::workspace_root(),
                state,
                fixture,
                &codex_path,
                &producer_path,
                &producer_sha256,
                Some((
                    independent_verifier_scenario::POLICY_REF,
                    &independent_verifier_scenario::CLAIMS,
                )),
            )?);
            admit_independent_verifier_input_root(state, fixture, input_root.path())?;
            install_signed_independent_verifier_fixture(
                state,
                fixture,
                &scenario,
                &verifier_bytes,
                reserved_resume_race,
            )
        },
        |_| {},
    )
    .await?;
    let producer_inputs =
        producer_inputs.context("signed Codex product fixture was not prepared")?;
    harness.retain_evidence_on_drop(true);
    let status = production_service(&harness, "service:node/status", json!({})).await?;
    require_direct_qualification_process_scope(&status)?;
    let captured_subject = capture_codex_subject_for_verifier(&harness, &producer_inputs).await?;
    ensure!(
        captured_subject["evidence"]["manifest_hash"] == scenario.subject_manifest_hash,
        "real Codex product manifest differs from the signed verifier subject pin"
    );
    let subject = production_service(
        &harness,
        "service:external-content/import",
        json!({
            "source":"retained_product",
            "witness_hash":captured_subject["witness_hash"],
            "witness_source":{"kind":"local_capture"},
            "maximum_bytes":268_435_456,
        }),
    )
    .await?;
    let staged = [
        subject,
        import_independent_verifier_tree(&harness, "controller", "content", 64 * 1024 * 1024)
            .await?,
        import_independent_verifier_tree(&harness, "tools", "content", 64 * 1024 * 1024).await?,
        import_independent_verifier_tree(&harness, "configurations", "content", 1024 * 1024)
            .await?,
    ];
    require_independent_verifier_imports_match_scenario(&staged, &scenario)?;
    for imported in &staged {
        bind_independent_verifier_tree(&harness, imported, &keys.publisher_fp()).await?;
    }
    harness.kill_daemon().await?;
    harness
        .respawn_with(move |command| {
            if let Some(child) = gate_child {
                common::ScopedReservedAttemptGate::attach(command, child)
                    .expect("bind signed scoped race gate");
            }
        })
        .await?;
    Ok((harness, scenario, captured_subject))
}

#[cfg(all(unix, feature = "handoff-test-support"))]
fn require_direct_qualification_process_scope(status: &Value) -> anyhow::Result<()> {
    anyhow::ensure!(
        status.pointer("/isolation/process_scopes/authority") == Some(&json!("qualified"))
            && status.pointer("/isolation/process_scopes/exclusive_session/ready")
                == Some(&json!(true)),
        "signed direct Codex qualification requires a genuinely bound, qualified host-runtime process scope before product capture; observed {}",
        status
            .pointer("/isolation/process_scopes")
            .unwrap_or(&Value::Null)
    );
    Ok(())
}

#[cfg(all(unix, feature = "handoff-test-support"))]
#[test]
fn direct_qualification_preflight_requires_host_scope_not_trusted_process_group() {
    assert!(
        require_direct_qualification_process_scope(&json!({
            "isolation": {"process_scopes": {
                "authority": "absent",
                "exclusive_session": {"ready": false},
                "trusted_exclusive_session": {"ready": true}
            }}
        }))
        .is_err()
    );
    assert!(
        require_direct_qualification_process_scope(&json!({
            "isolation": {"process_scopes": {
                "authority": "present_unqualified",
                "exclusive_session": {"ready": false}
            }}
        }))
        .is_err()
    );
    require_direct_qualification_process_scope(&json!({
        "isolation": {"process_scopes": {
            "authority": "qualified",
            "exclusive_session": {"ready": true}
        }}
    }))
    .unwrap();
}

#[cfg(all(unix, feature = "handoff-test-support"))]
#[tokio::test(flavor = "multi_thread")]
async fn fast_daemon_fixture_cannot_impersonate_qualified_direct_host() -> anyhow::Result<()> {
    use anyhow::ensure;

    let (harness, _) = DaemonHarness::start_fast().await?;
    let status = production_service(&harness, "service:node/status", json!({})).await?;
    ensure!(
        require_direct_qualification_process_scope(&status).is_err(),
        "unbound fast daemon fixture unexpectedly claimed qualified host process scopes"
    );
    Ok(())
}

#[cfg(all(unix, feature = "handoff-test-support"))]
fn require_exact_direct_scripted_turn(output: &str) -> anyhow::Result<()> {
    use anyhow::{Context as _, ensure};

    let mut response_ids = std::collections::BTreeSet::new();
    let mut started_thread = None;
    let mut started_turn = None;
    let mut completed_turns = 0usize;
    for line in output.lines() {
        let frame: Value = serde_json::from_str(line)
            .context("daemon-retained direct Codex output contains a non-JSON frame")?;
        ensure!(frame.is_object(), "direct Codex emitted a non-object frame");
        if let Some(id) = frame["id"].as_u64() {
            ensure!(
                (1..=3).contains(&id)
                    && response_ids.insert(id)
                    && frame.get("error").is_none()
                    && frame.get("result").is_some(),
                "direct Codex emitted a duplicate, error, or unexpected response: {frame}"
            );
            if id == 2 {
                ensure!(
                    response_ids.contains(&1),
                    "thread response preceded initialization"
                );
                started_thread = frame
                    .pointer("/result/thread/id")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
            if id == 3 {
                ensure!(
                    started_thread.is_some(),
                    "turn response preceded thread start"
                );
                started_turn = frame
                    .pointer("/result/turn/id")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
        }
        if frame["method"] == "turn/completed" {
            ensure!(
                started_thread.is_some()
                    && started_turn.is_some()
                    && frame["params"]["turn"]["status"] == "completed"
                    && frame["params"]["threadId"].as_str() == started_thread.as_deref()
                    && frame["params"]["turn"]["id"].as_str() == started_turn.as_deref(),
                "direct Codex completed a different or unsuccessful turn: {frame}"
            );
            completed_turns += 1;
        }
    }
    ensure!(
        response_ids == [1, 2, 3].into()
            && started_thread.is_some()
            && started_turn.is_some()
            && completed_turns == 1,
        "daemon-retained direct target did not exchange the exact scripted app-server turn"
    );
    Ok(())
}

#[cfg(all(unix, feature = "handoff-test-support"))]
#[test]
fn direct_scripted_turn_rejects_duplicate_error_and_foreign_completion() {
    let valid = [
        json!({"id":1,"result":{}}),
        json!({"id":2,"result":{"thread":{"id":"thread-1"}}}),
        json!({"id":3,"result":{"turn":{"id":"turn-1"}}}),
        json!({"method":"turn/completed","params":{"threadId":"thread-1","turn":{"id":"turn-1","status":"completed"}}}),
    ];
    let encode = |frames: &[Value]| {
        frames
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert!(require_exact_direct_scripted_turn(&encode(&valid)).is_ok());
    let mut duplicate = valid.to_vec();
    duplicate.insert(2, valid[1].clone());
    assert!(require_exact_direct_scripted_turn(&encode(&duplicate)).is_err());
    let mut errored = valid.clone();
    errored[2] = json!({"id":3,"error":{"code":-1,"message":"refused"}});
    assert!(require_exact_direct_scripted_turn(&encode(&errored)).is_err());
    let mut foreign = valid.clone();
    foreign[3]["params"]["threadId"] = json!("foreign-thread");
    assert!(require_exact_direct_scripted_turn(&encode(&foreign)).is_err());
    let mut failed = valid.clone();
    failed[3]["params"]["turn"]["status"] = json!("failed");
    assert!(require_exact_direct_scripted_turn(&encode(&failed)).is_err());
}

#[cfg(all(unix, feature = "handoff-test-support"))]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a host-backed disposable harness plus exact Codex/producer/verifier binaries; current fast fixture refuses scope preflight"]
async fn signed_independent_verifier_qualifies_direct_codex_diagnostic() -> anyhow::Result<()> {
    let (mut harness, scenario, captured_subject) = prepare_signed_direct_qualification_fixture(
        ryeos_codex_runtime_verifier::GuestCommandFixture::WorkspaceRgVersion,
        false,
        None,
    )
    .await?;
    let live = observe_direct_codex_diagnostic(&harness, &scenario, &captured_subject).await?;
    harness.kill_daemon().await?;
    check_direct_diagnostic_scoped(&harness.state_path, &scenario, &captured_subject, live)
}

/// Operational acceptance against an already prepared, disposable native
/// host service. Its administrator-owned association and signed node policy
/// are external prerequisites. This test never provisions or installs them.
#[cfg(all(unix, feature = "handoff-test-support"))]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires an explicitly prepared disposable supervised node, pinned final installed image and exact signed fixture"]
async fn host_backed_signed_direct_codex_diagnostic() -> anyhow::Result<()> {
    use anyhow::{Context as _, ensure};

    let host =
        host_backed_qualification::HostBackedQualificationEndpoint::from_explicit_disposable_node(
        )?;
    let status = production_service(&host, "service:node/status", json!({})).await?;
    host.require_running_status(&status)?;
    require_direct_qualification_process_scope(&status)?;
    let configuration = native_unsigned_direct_configuration(
        ryeos_codex_runtime_verifier::GuestCommandFixture::WorkspaceRgVersion,
    )?;
    let (input_root, admitted) = stage_independent_verifier_inputs(&configuration)?;
    let scenario = author_independent_verifier_scenario_from_public_import(
        input_root.path(),
        configuration,
        &admitted,
    )
    .await?;
    let fixture_publisher = common::fast_fixture::publisher_signing_key();
    let bundle = host.state_path().join("codex-runtime-fixture");
    for (relative, expected) in
        scenario.signed_sources(&fixture_publisher, common::fast_fixture::FAST_FIXTURE_TIME)?
    {
        let actual =
            lillux::read_regular_file_bounded_no_follow(&bundle.join(relative), 1024 * 1024)?;
        ensure!(
            actual == expected,
            "installed signed direct diagnostic differs from exact authored scenario"
        );
    }
    let verifier_path = PathBuf::from(
        std::env::var_os("RYEOS_TEST_CODEX_RUNTIME_VERIFIER_BIN")
            .context("RYEOS_TEST_CODEX_RUNTIME_VERIFIER_BIN is required")?,
    );
    let expected_verifier =
        lillux::read_regular_file_bounded_no_follow(&verifier_path, 64 * 1024 * 1024)?;
    let installed_verifier = lillux::read_regular_file_bounded_no_follow(
        &bundle
            .join(".ryeos/bin")
            .join(env!("RYEOSD_HOST_TRIPLE"))
            .join(independent_verifier_scenario::VERIFIER_BIN),
        64 * 1024 * 1024,
    )?;
    ensure!(
        installed_verifier == expected_verifier,
        "installed direct verifier differs from exact built payload"
    );

    // The externally prepared import root is a signed node-policy input.
    // Public imports prove that its actual bytes equal the authored scenario.
    let producer_inputs = preexisting_codex_producer_inputs(host.state_path())?;
    let captured_subject = capture_codex_subject_for_verifier(&host, &producer_inputs).await?;
    ensure!(
        captured_subject["evidence"]["manifest_hash"] == scenario.subject_manifest_hash,
        "host-backed Codex subject differs from signed direct scenario"
    );
    let subject = production_service(
        &host,
        "service:external-content/import",
        json!({
            "source":"retained_product",
            "witness_hash":captured_subject["witness_hash"],
            "witness_source":{"kind":"local_capture"},
            "maximum_bytes":268_435_456,
        }),
    )
    .await?;
    let staged = [
        subject,
        import_independent_verifier_tree(&host, "controller", "content", 64 * 1024 * 1024).await?,
        import_independent_verifier_tree(&host, "tools", "content", 64 * 1024 * 1024).await?,
        import_independent_verifier_tree(&host, "configurations", "content", 1024 * 1024).await?,
    ];
    require_independent_verifier_imports_match_scenario(&staged, &scenario)?;
    for imported in &staged {
        bind_independent_verifier_tree(
            &host,
            imported,
            &lillux::signature::compute_fingerprint(&fixture_publisher.public_key()),
        )
        .await?;
    }
    require_completed_producer_root_refused_as_direct_verifier(&host, &captured_subject).await?;
    // The disposable supervised node is owned by its supervisor and this
    // endpoint exposes no stop, so its scoped attempt is read in place; the
    // verifier root is terminal, so the attempt has retired.
    let live = observe_direct_codex_diagnostic(&host, &scenario, &captured_subject).await?;
    check_direct_diagnostic_scoped(host.state_path(), &scenario, &captured_subject, live)
}

/// The same signed product, relationship and admitted Bundle policy must not
/// turn its completed producer into a verifier. This is a real retained root,
/// so the refusal exercises the sealed qualification-purpose join rather than
/// merely rejecting a nonexistent thread ID.
#[cfg(all(unix, feature = "handoff-test-support"))]
async fn require_completed_producer_root_refused_as_direct_verifier(
    host: &host_backed_qualification::HostBackedQualificationEndpoint,
    captured_subject: &Value,
) -> anyhow::Result<()> {
    use anyhow::{Context as _, ensure};

    let captured: ProductCaptureEvidence =
        serde_json::from_value(captured_subject["evidence"].clone())
            .context("host diagnostic has no typed captured product evidence")?;
    ensure!(
        captured.chain_root_id == captured.thread_id
            && captured_subject["witness_hash"]
                .as_str()
                .is_some_and(lillux::valid_hash),
        "negative diagnostic lacks an exact completed producer root"
    );
    let (status, response) = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        host.post_execute(
            "service:external-content/qualify-product",
            json!({
                "witness_hash":captured_subject["witness_hash"],
                "witness_source":{"kind":"local_capture"},
                "relationship_name":"runtime_to_external_authoring_worker",
                "verifier_chain_root_id":captured.chain_root_id,
                "verifier_thread_id":captured.thread_id,
            }),
        ),
    )
    .await
    .context("completed producer-root refusal timed out; retain state, do not retry")??;
    ensure!(
        !status.is_success()
            && response.get("qualification_hash").is_none()
            && response
                .to_string()
                .contains("qualification verifier has no admitted launch purpose"),
        "completed product producer was accepted as a direct verifier, or refusal missed its sealed purpose: {status}: {response}"
    );
    Ok(())
}

#[cfg(all(unix, feature = "handoff-test-support"))]
fn preexisting_codex_producer_inputs(
    state: &Path,
) -> anyhow::Result<codex_runtime_producer::ProductionInputs> {
    use anyhow::{Context as _, ensure};

    let bundle = state.join(".ryeos/bundles/codex/.ryeos");
    // The disposable production fixture installs the Graph, Tool and product
    // relationship; activation remains signed source in the exact checkout.
    let activation = std::fs::read_to_string(
        common::workspace_root()
            .join("bundles/codex/.ryeos/config/codex/guest-runtime-activation.yaml"),
    )?;
    let activation: Value =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&activation))?;
    let tool = std::fs::read_to_string(bundle.join("tools/codex/guest-runtime/produce.yaml"))?;
    let tool: Value = serde_yaml::from_str(&lillux::signature::strip_signature_lines(&tool))?;
    let member = &activation["sources"][0]["members"][0];
    let file_sha256 = member["sha256"]
        .as_str()
        .filter(|hash| lillux::valid_hash(hash))
        .context("installed Codex producer lacks exact member hash")?
        .to_owned();
    let maximum_bytes = member["maximum_bytes"]
        .as_u64()
        .filter(|bound| (1..=268_435_456).contains(bound))
        .context("installed Codex producer has invalid member bound")?;
    let input_manifest_hash = tool["external_content"][0]["digest"]
        .as_str()
        .filter(|hash| lillux::valid_hash(hash))
        .context("installed Codex producer has no exact input manifest")?
        .to_owned();
    ensure!(
        activation["consumer_ref"] == codex_runtime_producer::CONSUMER_REF
            && member["path"] == "bin/codex"
            && member["executable"] == true,
        "installed Codex producer selected a different consumer or executable"
    );
    let pinned = lillux::secure_fs::open_pinned_regular_file_no_follow(
        &state.join("codex-fixture-inputs/codex"),
    )?;
    let observed = pinned.observation()?;
    ensure!(
        (1..=maximum_bytes).contains(&observed.size())
            && pinned.digest_stable_exact(&observed)? == file_sha256,
        "prepared Codex producer input differs from installed exact member"
    );
    let expected_producer_sha256 = std::env::var("RYEOS_TEST_CODEX_GUEST_RUNTIME_PRODUCER_SHA256")
        .context("RYEOS_TEST_CODEX_GUEST_RUNTIME_PRODUCER_SHA256 is required")?;
    let producer_path = bundle
        .join("bin")
        .join(env!("RYEOSD_HOST_TRIPLE"))
        .join("ryeos-codex-guest-runtime-producer");
    let producer = lillux::secure_fs::open_pinned_regular_file_no_follow(&producer_path)?;
    let producer_observation = producer.observation()?;
    ensure!(
        lillux::valid_hash(&expected_producer_sha256)
            && producer.digest_stable_exact(&producer_observation)? == expected_producer_sha256,
        "installed Codex producer differs from exact pinned static payload"
    );
    Ok(codex_runtime_producer::ProductionInputs {
        file_sha256,
        input_manifest_hash,
        maximum_bytes,
        total_bytes: observed.size(),
        producer_sha256: expected_producer_sha256,
    })
}

#[cfg(all(unix, feature = "handoff-test-support"))]
async fn observe_direct_codex_diagnostic(
    harness: &impl QualificationEndpoint,
    scenario: &independent_verifier_scenario::IndependentVerifierScenario,
    captured_subject: &Value,
) -> anyhow::Result<DirectDiagnosticLive> {
    use anyhow::{Context as _, ensure};

    let launch_id = format!("L-{:032x}", rand::random::<u128>());
    eprintln!("direct Codex diagnostic launch_id={launch_id}; do not relaunch on uncertainty");
    let accepted = production_service(
        harness,
        "service:external-content/launch-product-qualification",
        json!({
            "launch_id":launch_id,
            "witness_hash":captured_subject["witness_hash"],
            "witness_source":{"kind":"local_capture"},
            "relationship_name":"runtime_to_external_authoring_worker",
            "project_context":null,
        }),
    )
    .await?;
    ensure!(
        accepted["status"] == "accepted" && accepted["launch_id"] == launch_id,
        "qualification launch did not return an exact accepted coordinate: {accepted}"
    );
    let root = accepted["thread_id"]
        .as_str()
        .context("accepted direct verifier root absent")?
        .to_owned();
    let terminal = tokio::time::timeout(std::time::Duration::from_secs(330), async {
        loop {
            let detail =
                production_service(harness, "service:threads/get", json!({"thread_id":root}))
                    .await?;
            ensure!(
                detail.pointer("/thread/thread_id") == Some(&json!(root)),
                "qualification point read changed root identity"
            );
            let status = detail
                .pointer("/thread/status")
                .and_then(Value::as_str)
                .context("qualification root status absent")?;
            if ryeos_state::objects::ThreadStatus::from_str_lossy(status)
                .is_some_and(|status| status.is_terminal())
            {
                return Ok::<_, anyhow::Error>(detail);
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .context("accepted qualification observation timed out; do not relaunch")??;
    ensure!(
        terminal.pointer("/thread/status") == Some(&json!("completed"))
            && terminal.pointer("/result/outcome_code") == Some(&json!("exit:0"))
            && terminal.pointer("/result/error") == Some(&Value::Null),
        "direct verifier did not complete successfully: {terminal}"
    );
    let result = ryeos_state::external_content::products::qualification::ProductQualificationResult::from_value(
        terminal
            .pointer("/result/result")
            .with_context(|| format!("direct verifier has no qualification result: {terminal}"))?,
    )?;
    ensure!(
        result.claims
            == independent_verifier_scenario::CLAIMS
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>()
            && result.subject_manifest_hash == scenario.subject_manifest_hash,
        "direct verifier did not propose the exact signed diagnostic claims"
    );
    let published = production_service(
        harness,
        "service:external-content/qualify-product",
        json!({
            "witness_hash":captured_subject["witness_hash"],
            "witness_source":{"kind":"local_capture"},
            "relationship_name":"runtime_to_external_authoring_worker",
            "verifier_chain_root_id":root,
            "verifier_thread_id":root,
        }),
    )
    .await?;
    let qualification_hash = published["qualification_hash"]
        .as_str()
        .filter(|hash| lillux::valid_hash(hash))
        .context("direct diagnostic qualification was not published")?;
    let cas = lillux::CasStore::new(harness.state_path().join(".ryeos/state/objects"));
    let attestation: ryeos_state::objects::Attestation = serde_json::from_value(
        cas.get_object(qualification_hash)?
            .context("published direct diagnostic attestation is missing from CAS")?,
    )?;
    let evidence = ryeos_state::external_content::products::qualification::ProductQualificationEvidence::from_attestation(&attestation)?;
    Ok(DirectDiagnosticLive {
        launch_id,
        root,
        terminal,
        result,
        qualification_hash: qualification_hash.to_owned(),
        evidence,
    })
}

/// What a direct diagnostic's live phase observed through the daemon's routes:
/// the completed verifier root, its result, and the published qualification.
#[cfg(all(unix, feature = "handoff-test-support"))]
struct DirectDiagnosticLive {
    launch_id: String,
    root: String,
    terminal: Value,
    result: ryeos_state::external_content::products::qualification::ProductQualificationResult,
    qualification_hash: String,
    evidence: ryeos_state::external_content::products::qualification::ProductQualificationEvidence,
}

/// Join a direct diagnostic's live observations to the daemon-retained scoped
/// observation, read from the Runtime store at `state_path`. The node must
/// already have exited; its verifier root is terminal, so the scoped attempt
/// has retired.
#[cfg(all(unix, feature = "handoff-test-support"))]
fn check_direct_diagnostic_scoped(
    state_path: &Path,
    scenario: &independent_verifier_scenario::IndependentVerifierScenario,
    captured_subject: &Value,
    live: DirectDiagnosticLive,
) -> anyhow::Result<()> {
    use anyhow::{Context as _, ensure};

    let DirectDiagnosticLive {
        launch_id,
        root,
        terminal,
        result,
        qualification_hash,
        evidence,
    } = live;
    let scoped = exact_scoped_producer_observation(state_path, &root)?;
    let recipe_digest = scenario.expected_producer_recipe.digest()?;
    ensure!(
        scoped["launch_owner"]["thread_id"] == root
            && scoped["recipe_digest"] == recipe_digest
            && scoped["producer_source"]["recipe_digest"] == recipe_digest
            && scoped["relay_handoff"].is_object()
            && scoped["relay_handoff"]["attempt_id"] == scoped["attempt_id"]
            && scoped["applied_launch"].is_object()
            && scoped["process_identity"].is_object(),
        "direct scoped attempt lacks joined daemon execution evidence"
    );
    let output = scoped["stdout"]
        .as_str()
        .context("direct Codex target has no daemon-retained app-server output")?;
    require_exact_direct_scripted_turn(output)?;
    let observation_object_hash = lillux::sha256_hex(lillux::canonical_json(&scoped)?.as_bytes());
    ensure!(
        result.probe_evidence["scoped_attempt"]
            == json!({
                "attempt_id":scoped["attempt_id"],
                "scenario_id":scenario.profile.producer_scenario_id,
                "observation_object_hash":observation_object_hash,
            }),
        "verifier result did not name the exact daemon-retained scoped observation"
    );
    let proof = evidence
        .execution_proof
        .subordinate_attempt
        .as_ref()
        .and_then(
            ryeos_state::external_content::products::qualification::ProductQualificationSubordinateAttemptProof::scoped_producer,
        )
        .context("published direct diagnostic lacks daemon scoped-producer attempt proof")?;
    ensure!(
        evidence.product_witness_hash == captured_subject["witness_hash"]
            && evidence.verifier.chain_root_id == root
            && evidence.verifier.thread_id == root
            && evidence.result == result
            && proof.attempt_id == scoped["attempt_id"]
            && proof.scenario_id == scenario.profile.producer_scenario_id
            && proof.observation_object_hash == observation_object_hash,
        "published direct diagnostic differs from the completed verifier and daemon observation"
    );
    eprintln!(
        "signed direct verifier diagnostic evidence: {}",
        json!({
            "launch_id":launch_id,"root":root,"terminal":terminal,
            "scoped_attempt":scoped["attempt_id"],
            "scoped_receipt":scoped["natural_empty_receipt_digest"],
            "provider_contact_kind":"credential-free scripted local peer",
            "qualification_hash":qualification_hash,
            "qualification_claims_issued":true,
        })
    );
    Ok(())
}

#[cfg(all(unix, feature = "handoff-test-support"))]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a host-backed disposable harness plus exact Codex/producer/verifier binaries; current fast fixture refuses scope preflight"]
async fn signed_independent_verifier_proves_reserved_resume_race_and_fails_closed()
-> anyhow::Result<()> {
    use anyhow::{Context as _, ensure};

    let (mut gate, child) = common::ScopedReservedAttemptGate::pair()?;
    let (mut harness, scenario, captured_subject) = prepare_signed_direct_qualification_fixture(
        ryeos_codex_runtime_verifier::GuestCommandFixture::WorkspaceRgVersion,
        true,
        Some(child),
    )
    .await?;
    let launch_id = "L-45e7fd8950c6f85790be5301dcd066cb";
    let accepted = production_service(
        &harness,
        "service:external-content/launch-product-qualification",
        json!({
            "launch_id":launch_id,
            "witness_hash":captured_subject["witness_hash"],
            "witness_source":{"kind":"local_capture"},
            "relationship_name":"runtime_to_external_authoring_worker",
            "project_context":null,
        }),
    )
    .await?;
    ensure!(
        accepted["status"] == "accepted" && accepted["launch_id"] == launch_id,
        "race qualification launch did not return an exact accepted coordinate: {accepted}"
    );
    let root = accepted["thread_id"]
        .as_str()
        .context("accepted race verifier root absent")?
        .to_owned();
    // The polling future borrows the daemon; it ends before the daemon stops.
    let (held, terminal) = {
        let terminal = tokio::time::timeout(std::time::Duration::from_secs(330), async {
            loop {
                let detail =
                    production_service(&harness, "service:threads/get", json!({"thread_id":root}))
                        .await?;
                ensure!(
                    detail.pointer("/thread/thread_id") == Some(&json!(root)),
                    "race qualification point read changed root identity"
                );
                let status = detail
                    .pointer("/thread/status")
                    .and_then(Value::as_str)
                    .context("race qualification root status absent")?;
                if ryeos_state::objects::ThreadStatus::from_str_lossy(status)
                    .is_some_and(|status| status.is_terminal())
                {
                    return Ok::<_, anyhow::Error>(detail);
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        });
        tokio::pin!(terminal);
        let reached_result = {
            let reached = gate.wait_reached();
            tokio::pin!(reached);
            tokio::select! {
                evidence = &mut reached => evidence,
                result = &mut terminal => {
                    anyhow::bail!("race root terminated before reserved RESUME gate: {}", result??);
                }
            }
        };
        let held = match reached_result {
            Ok(held) => held,
            Err(error) => {
                // The accepted root may still be parked at Reserved. Settle the
                // test gate, then point-read that exact root instead of leaving
                // a live accepted qualification behind an observation timeout.
                let release = gate.release();
                let observed = terminal.await;
                return Err(error.context(format!(
                    "reserved RESUME gate observation failed for {root}; release={release:?}; exact terminal={observed:?}"
                )));
            }
        };
        gate.release()?;
        let terminal = terminal
            .await
            .context("accepted race qualification observation timed out; do not relaunch")??;
        (held, terminal)
    };
    ensure!(
        terminal.pointer("/thread/status") == Some(&json!("failed")),
        "incomplete verifier incorrectly qualified or failed to terminate"
    );
    let error = terminal
        .pointer("/result/error/stderr")
        .with_context(|| format!("failed race verifier has no tool stderr: {terminal}"))?;
    ensure!(
        serde_json::to_string(error)?.contains(
            "direct scoped START/RESUME locators, applied environment and frozen candidate joined"
        ),
        "verifier failed for a reason other than its explicit no-claims gate"
    );
    ensure!(
        held["root_thread_id"] == root
            && held["attempt_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("scoped-"))
            && held["launch_owner"]["thread_id"] == root,
        "reserved RESUME gate differs from accepted verifier root"
    );
    // The verifier root is terminal, so the scoped attempt has retired; its
    // row is read while the daemon is stopped.
    harness.kill_daemon().await?;
    let scoped = exact_scoped_producer_observation(&harness.state_path, &root)?;
    let recipe_digest = scenario.expected_producer_recipe.digest()?;
    ensure!(
        held["attempt_id"] == scoped["attempt_id"]
            && held["launch_owner"] == scoped["launch_owner"]
            && scoped["recipe_digest"] == recipe_digest
            && scoped["producer_source"]["recipe_digest"] == recipe_digest
            && scoped["relay_handoff"]["attempt_id"] == scoped["attempt_id"]
            && scoped["applied_launch"].is_object()
            && scoped["process_identity"].is_object(),
        "reserved gate does not match the sole observed scoped attempt"
    );
    eprintln!(
        "signed independent verifier fail-closed evidence: {}",
        json!({
            "launch_id":launch_id,"root":root,"terminal":terminal,
            "scoped_attempt":scoped["attempt_id"],
            "scoped_receipt":scoped["natural_empty_receipt_digest"],
            "scoped_success":scoped["producer_exit_clean"],
            "resume_observed_at_reserved_before_release":true,
            "provider_contact_kind":"credential-free scripted local peer",
            "verifier_no_claims_error_observed":true,
        })
    );
    Ok(())
}

fn ordinary_lifecycle_contacts(provider: &Path) -> anyhow::Result<Vec<u8>> {
    let root = lillux::PinnedDirectory::open(provider)?.context("retained provider root")?;
    let file = root
        .open_pinned_regular(std::ffi::OsStr::new("lifecycle-contacts.json"), false)?
        .context("provider lifecycle contact witness absent")?;
    let bytes = file.read_bounded(256 * 1024)?;
    let value: Value = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(
        lillux::canonical_json(&value)?.as_bytes() == bytes,
        "noncanonical contact witness"
    );
    anyhow::ensure!(value["schema"] == 1, "unknown contact witness schema");
    let contacts = value["contacts"].as_array().context("contact entries")?;
    anyhow::ensure!(
        !contacts.is_empty() && contacts.len() <= 256,
        "invalid contact witness size"
    );
    for (index, contact) in contacts.iter().enumerate() {
        anyhow::ensure!(
            contact["sequence"] == (index + 1) as u64,
            "contact sequence changed"
        );
        anyhow::ensure!(
            contact["request_sha256"]
                .as_str()
                .is_some_and(lillux::valid_hash),
            "invalid contact digest"
        );
    }
    for operation in ["allocate", "activate_supervisor", "terminate"] {
        anyhow::ensure!(
            contacts.iter().any(|entry| entry["operation"] == operation),
            "missing lifecycle boundary {operation}"
        );
    }
    Ok(bytes)
}

fn verify_ordinary_chain(chain: &Value, root: &str, children: &[String]) -> anyhow::Result<()> {
    let threads = chain["threads"]
        .as_array()
        .context("exact graph chain threads")?;
    anyhow::ensure!(
        threads.len() == 1,
        "ordinary graph changed chain membership"
    );
    let thread = &threads[0];
    anyhow::ensure!(
        thread["thread_id"] == root
            && thread["chain_root_id"] == root
            && thread["status"] == "completed"
            && thread.get("successor_thread_id") == Some(&Value::Null),
        "ordinary graph root is not completed without a successor"
    );
    // Spawned children own independent chains. The public chain service still
    // returns their outbound edges; these are not continuation membership.
    let edges = chain["edges"]
        .as_array()
        .context("exact graph chain edges")?;
    anyhow::ensure!(
        edges.len() == children.len(),
        "ordinary child edge count differs"
    );
    let expected: std::collections::BTreeSet<_> = children.iter().map(String::as_str).collect();
    anyhow::ensure!(
        expected.len() == children.len(),
        "duplicate ordinary child identities"
    );
    let mut observed = std::collections::BTreeSet::new();
    for edge in edges {
        let target = edge["target_thread_id"]
            .as_str()
            .context("ordinary edge target")?;
        anyhow::ensure!(
            edge["chain_root_id"] == root
                && edge["source_thread_id"] == root
                && edge["edge_type"] == "spawned"
                && edge["metadata"] == "dispatch"
                && expected.contains(target)
                && observed.insert(target),
            "ordinary chain edge does not match the exact dispatched child"
        );
    }
    anyhow::ensure!(
        observed == expected,
        "ordinary chain lost a dispatched child"
    );
    Ok(())
}

#[test]
fn ordinary_chain_distinguishes_spawned_children_from_continuations() {
    let root = "T-root";
    let child = "T-child".to_owned();
    let chain = json!({
        "threads":[{"thread_id":root,"chain_root_id":root,"status":"completed","successor_thread_id":null}],
        "edges":[{"chain_root_id":root,"source_thread_id":root,"target_thread_id":child,"edge_type":"spawned","metadata":"dispatch"}]
    });
    let children = vec![child];
    verify_ordinary_chain(&chain, root, &children).unwrap();
    let mut replay = chain.clone();
    replay["edges"] = json!([]);
    verify_ordinary_chain(&replay, root, &[]).unwrap();
    assert!(verify_ordinary_chain(&chain, root, &[]).is_err());
    assert!(verify_ordinary_chain(&replay, root, &children).is_err());
    for field in [
        "chain_root_id",
        "source_thread_id",
        "target_thread_id",
        "edge_type",
        "metadata",
    ] {
        let mut bad = chain.clone();
        bad["edges"][0][field] = json!("wrong");
        assert!(
            verify_ordinary_chain(&bad, root, &children).is_err(),
            "accepted wrong {field}"
        );
    }
    let mut duplicate = chain.clone();
    duplicate["edges"]
        .as_array_mut()
        .unwrap()
        .push(chain["edges"][0].clone());
    assert!(verify_ordinary_chain(&duplicate, root, &children).is_err());
    assert!(
        verify_ordinary_chain(&duplicate, root, &[children[0].clone(), "T-other".into()]).is_err()
    );
    for field in [
        "thread_id",
        "chain_root_id",
        "status",
        "successor_thread_id",
    ] {
        let mut bad = chain.clone();
        bad["threads"][0][field] = json!("wrong");
        assert!(
            verify_ordinary_chain(&bad, root, &children).is_err(),
            "accepted wrong root {field}"
        );
    }
    let mut continued = chain.clone();
    continued["threads"]
        .as_array_mut()
        .unwrap()
        .push(chain["threads"][0].clone());
    assert!(verify_ordinary_chain(&continued, root, &children).is_err());
}

/// One recorded launch observed through the daemon's services: its terminal
/// detail, dispatch evidence, public chain and root thread. Its launch links
/// are read from the stopped node by the caller.
async fn ordinary_recorded_pass(
    fixture: &OrdinaryPublicFixture,
    launch_id: &str,
) -> anyhow::Result<(
    Value,
    ryeos_runtime::callback_contract::RuntimeDispatchEvidence,
    Value,
    String,
)> {
    let request = ordinary_direct::recorded_request(
        fixture.project.path(),
        &fixture.snapshot_hash,
        ExecutionResponse::Accepted,
    )?;
    ordinary_recorded_pass_of(fixture, launch_id, request).await
}

/// The same observation for any recorded graph launch request.
async fn ordinary_recorded_pass_of(
    fixture: &OrdinaryPublicFixture,
    launch_id: &str,
    mut request: Value,
) -> anyhow::Result<(
    Value,
    ryeos_runtime::callback_contract::RuntimeDispatchEvidence,
    Value,
    String,
)> {
    request["launch_id"] = json!(launch_id);
    // Ingress observation is never retried, including timeout or lost ACK.
    let (status, accepted) = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        fixture.harness.post_json("/execute/launch", request),
    )
    .await
    .context("recorded external acceptance uncertain; retain launch ID, never relaunch")??;
    anyhow::ensure!(
        status == reqwest::StatusCode::ACCEPTED,
        "recorded graph refused: {status}: {accepted}"
    );
    assert_eq!(accepted["launch_id"], launch_id);
    let root = accepted["thread_id"]
        .as_str()
        .context("accepted recorded root")?
        .to_owned();
    eprintln!("recorded external accepted: launch_id={launch_id}, root={root}");
    let detail = tokio::time::timeout(std::time::Duration::from_secs(180), async {
        loop {
            let response = production_service(
                &fixture.harness,
                "service:threads/get",
                json!({"thread_id":root}),
            )
            .await?;
            let status = response
                .pointer("/thread/status")
                .and_then(Value::as_str)
                .context("exact recorded thread status")?;
            if ryeos_state::objects::ThreadStatus::from_str_lossy(status)
                .is_some_and(|status| status.is_terminal())
            {
                return Ok::<_, anyhow::Error>(response);
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .context("recorded root observation expired; inspect original root, never relaunch")??;
    let receipts = production_service(
        &fixture.harness,
        "service:threads/receipts",
        json!({"thread_id":root}),
    )
    .await?;
    let chain = production_service(
        &fixture.harness,
        "service:threads/chain",
        json!({"thread_id":root}),
    )
    .await?;
    eprintln!(
        "recorded external evidence: {}",
        json!({
            "launch_id":launch_id,"detail":detail,"receipts":receipts,"chain":chain,
        })
    );
    if detail["thread"]["status"] != "completed" {
        // The root only says its child failed; the child's own thread carries
        // the reason, so print every thread the node knows.
        let children = production_service(
            &fixture.harness,
            "service:threads/children",
            json!({"thread_id": root}),
        )
        .await
        .unwrap_or(Value::Null);
        eprintln!("recorded external children of {root}: {children}");
        let stderr = fixture.harness.stderr_so_far();
        let noteworthy: Vec<&str> = stderr
            .lines()
            .filter(|line| {
                line.contains(" ERROR ")
                    || line.contains(" WARN ")
                    || line.to_ascii_lowercase().contains("refus")
                    || line.to_ascii_lowercase().contains("failed")
                    || line.contains("ordinary-direct")
            })
            .collect();
        let tail: Vec<&str> = stderr.lines().collect();
        eprintln!(
            "recorded external daemon stderr, unfiltered tail:\n{}",
            tail[tail.len().saturating_sub(50)..].join("\n")
        );
        eprintln!(
            "recorded external daemon stderr, {} noteworthy lines (last 60):\n{}",
            noteworthy.len(),
            noteworthy[noteworthy.len().saturating_sub(60)..].join("\n")
        );
        for child in children["children"].as_array().into_iter().flatten() {
            if let Some(id) = child["thread_id"].as_str() {
                let diagnostics = production_service(
                    &fixture.harness,
                    "service:threads/diagnostics",
                    json!({"thread_id": id}),
                )
                .await
                .unwrap_or(Value::Null);
                eprintln!("recorded external child diagnostics {id}: {diagnostics}");
            }
        }
        let listed = production_service(&fixture.harness, "service:threads/list", json!({}))
            .await
            .unwrap_or(Value::Null);
        for row in listed["rows"].as_array().into_iter().flatten() {
            if let Some(id) = row["thread_id"].as_str() {
                let thread = production_service(
                    &fixture.harness,
                    "service:threads/get",
                    json!({"thread_id": id}),
                )
                .await
                .unwrap_or(Value::Null);
                eprintln!("recorded external thread {id}: {thread}");
                let diagnostics = production_service(
                    &fixture.harness,
                    "service:threads/diagnostics",
                    json!({"thread_id": id}),
                )
                .await
                .unwrap_or(Value::Null);
                eprintln!("recorded external diagnostics {id}: {diagnostics}");
            }
        }
    }
    anyhow::ensure!(
        detail["thread"]["status"] == "completed",
        "recorded graph did not complete: {detail}"
    );
    assert_eq!(detail["thread"]["thread_id"], root);
    assert_eq!(detail["thread"]["chain_root_id"], root);
    assert_eq!(
        detail["thread"]["project_authority"]["base_snapshot_hash"],
        fixture.snapshot_hash
    );
    assert_eq!(
        detail["thread"]["project_authority"]["snapshot_hash"],
        fixture.snapshot_hash
    );
    let nodes = receipts["receipts"]
        .as_array()
        .context("recorded graph receipts")?;
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0]["node"], "run");
    assert!(nodes[0]["error"].is_null());
    let dispatch: ryeos_runtime::callback_contract::RuntimeDispatchEvidence =
        serde_json::from_value(nodes[0]["dispatch"].clone())?;
    dispatch.validate()?;
    Ok((detail, dispatch, chain, root))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires current daemon/synthetic binaries and native guest isolation prerequisites"]
async fn recorded_external_tool_replays_after_real_daemon_restart() -> anyhow::Result<()> {
    use ryeos_runtime::callback_contract::{
        RuntimeDispatchEffectClass, RuntimeDispatchPublication, RuntimeDispatchSource,
    };
    // SAFETY: set before any thread of this test runs; this test is run alone.
    unsafe {
        std::env::set_var(
            "RUST_LOG",
            "info,ryeosd=debug,ryeos_executor=debug,ryeos_graph_runtime=debug",
        );
    }
    let mut fixture = prepare_public_ordinary_fixture(true).await?;
    let (first, executed, first_chain, first_root) =
        ordinary_recorded_pass(&fixture, "L-f87889391aeb628e19d2cf0ab3444501").await?;
    assert_eq!(executed.source, RuntimeDispatchSource::Executed);
    assert_eq!(executed.effect_class, RuntimeDispatchEffectClass::Recorded);
    assert_eq!(executed.publication, RuntimeDispatchPublication::Inserted);
    assert!(executed.effect_identity.is_some() && executed.record_hash.is_some());
    assert_eq!(executed.replayed_from, None);
    let provider = fixture.provider.path().join("provider");
    let contacts = ordinary_lifecycle_contacts(&provider)?;
    let first_result = first
        .pointer("/result/result/result")
        .context("recorded graph return")?;
    assert!(
        first_result
            .to_string()
            .contains("selected-runtime-program-v1")
    );
    assert!(
        !fixture.relay.0.is_finished(),
        "channel relay stopped before restart"
    );

    // Only after authoritative completion and independently proved guest
    // death. Restart this disposable daemon, preserving its exact state,
    // endpoint, source, product binding and action. No installed node changes.
    // The launch links are read while it is stopped.
    fixture.harness.kill_daemon().await?;
    let children = ordinary_linked_children(&fixture.harness.state_path, &first_root);
    fixture.harness.respawn_with(|_| {}).await?;
    assert_eq!(
        ordinary_lifecycle_contacts(&provider)?,
        contacts,
        "restart contacted provider lifecycle"
    );
    assert!(
        !fixture.relay.0.is_finished(),
        "channel relay stopped during restart"
    );
    verify_ordinary_chain(&first_chain, &first_root, &children)?;
    assert_eq!(
        children.len(),
        1,
        "first action must launch exactly one external Tool"
    );
    let child = production_service(
        &fixture.harness,
        "service:threads/get",
        json!({"thread_id":children[0]}),
    )
    .await?;
    eprintln!("recorded external authoritative child: {child}");
    assert_eq!(child["thread"]["status"], "completed");
    assert_eq!(child["thread"]["item_ref"], ordinary_direct::TOOL_REF);
    ordinary_evidence::verify(
        &fixture.harness.state_path,
        &child["thread"],
        &child["result"]["result"],
        &child["artifacts"],
        &fixture.snapshot_hash,
    )?;
    let (second, replayed, second_chain, second_root) =
        ordinary_recorded_pass(&fixture, "L-f87889391aeb628e19d2cf0ab3444502").await?;
    assert_eq!(replayed.source, RuntimeDispatchSource::EffectRecord);
    assert_eq!(replayed.effect_class, RuntimeDispatchEffectClass::Recorded);
    assert_eq!(
        replayed.publication,
        RuntimeDispatchPublication::NotApplicable
    );
    assert_eq!(replayed.action_digest, executed.action_digest);
    assert_eq!(replayed.effect_identity, executed.effect_identity);
    assert_eq!(replayed.record_hash, executed.record_hash);
    assert_eq!(replayed.replayed_from, executed.record_hash);
    assert_eq!(second.pointer("/result/result/result"), Some(first_result));

    fixture.harness.kill_daemon().await?;
    let replay_children = ordinary_linked_children(&fixture.harness.state_path, &second_root);
    verify_ordinary_chain(&second_chain, &second_root, &replay_children)?;
    assert!(replay_children.is_empty(), "effect replay launched a child");
    assert_eq!(
        ordinary_lifecycle_contacts(&provider)?,
        contacts,
        "effect replay contacted provider lifecycle"
    );

    // The checks above are over. The varied launches below execute and so
    // contact the provider; they come after the replay's own no-contact claim.
    fixture.harness.respawn_with(|_| {}).await?;
    // The replay report and `ryeos node doctor`'s graph_replay row, read on
    // this recorded graph. The graph above ran twice: a Miss, then a Replay.
    // Any replay among a node's newest observed runs clears it, so neither
    // names the node.
    let report =
        production_service(&fixture.harness, "service:graph/replay-report", json!({})).await?;
    assert_eq!(report["never_replayed_after_runs"], 3, "{report:#}");
    assert_eq!(
        report["nodes"],
        json!([]),
        "replayed node named: {report:#}"
    );
    let row = doctor_graph_replay_row(&fixture.harness);
    assert_eq!(row["status"], "ok", "{row:#}");
    assert_eq!(row["detail"]["nodes"], json!([]), "{row:#}");

    // A second recorded graph whose one action carries a different marker on
    // each run, so its effect identity is new every time: three Misses and no
    // Replay. The never-replayed finding comes from the varied marker, so a
    // later change to what the effect identity covers fails this test on
    // purpose. The report and doctor name its node `run` by id.
    for (launch, marker) in [
        ("L-f87889391aeb628e19d2cf0ab3444503", "first"),
        ("L-f87889391aeb628e19d2cf0ab3444504", "second"),
        ("L-f87889391aeb628e19d2cf0ab3444505", "third"),
    ] {
        let request = ordinary_direct::varied_request(
            fixture.project.path(),
            &fixture.snapshot_hash,
            ExecutionResponse::Accepted,
            marker,
        )?;
        let (_, miss, _, _) = ordinary_recorded_pass_of(&fixture, launch, request).await?;
        assert_eq!(miss.source, RuntimeDispatchSource::Executed, "{marker}");
        assert_eq!(
            miss.publication,
            RuntimeDispatchPublication::Inserted,
            "{marker}"
        );
    }
    let report =
        production_service(&fixture.harness, "service:graph/replay-report", json!({})).await?;
    let named = report["nodes"].as_array().context("report nodes")?;
    assert_eq!(
        named.len(),
        1,
        "exactly the varied graph's node: {report:#}"
    );
    assert_eq!(named[0]["node"], "run", "{report:#}");
    assert_eq!(named[0]["runs_observed"], 3, "{report:#}");
    assert_eq!(named[0]["misses"], 3, "{report:#}");
    assert!(
        named[0]["graph"]
            .as_str()
            .is_some_and(|graph| graph.contains("ordinary-direct/varied")),
        "the finding names the varied graph, not the replayed one: {report:#}"
    );
    let row = doctor_graph_replay_row(&fixture.harness);
    assert_eq!(row["status"], "warn", "{row:#}");
    let doctor_nodes = row["detail"]["nodes"].as_array().context("doctor nodes")?;
    assert_eq!(doctor_nodes.len(), 1, "{row:#}");
    assert_eq!(doctor_nodes[0]["node"], "run", "{row:#}");
    assert_eq!(doctor_nodes[0]["graph"], named[0]["graph"], "{row:#}");
    eprintln!(
        "recorded external replay summary: {}",
        json!({
            "first_root":first["thread"]["thread_id"],"second_root":second["thread"]["thread_id"],
            "snapshot":fixture.snapshot_hash,"executed":executed,"replayed":replayed,
            "lifecycle_contact_witness_sha256":lillux::sha256_hex(&contacts),
            "executed_count":1,"effect_record_count":1,"new_provider_lifecycle_calls":0,
            "inspection_subprocesses_outside_contact_claim":true,
        })
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "build synthetic adapter bins and set RYEOS_TEST_SYNTHETIC_BIN_DIR"]
async fn signed_external_adapter_remains_admitted_after_real_daemon_restart() {
    let directory = PathBuf::from(
        std::env::var_os("RYEOS_TEST_SYNTHETIC_BIN_DIR")
            .expect("RYEOS_TEST_SYNTHETIC_BIN_DIR must identify exact built test binaries"),
    );
    let adapter = artifact(&directory, "ryeos-synthetic-external-lifecycle-adapter");
    let supervisor = artifact(&directory, "ryeos-synthetic-external-candidate-supervisor");
    let launcher = artifact(&directory, "ryeos-synthetic-external-candidate-launcher");
    let connector = artifact(&directory, "ryeos-synthetic-external-candidate-connector");
    let configuration = artifact(&directory, "ryeos-synthetic-codex-external-configuration");
    let artifacts = signed_bundle::SyntheticExternalArtifacts {
        adapter: &adapter,
        supervisor: &supervisor,
        launcher: &launcher,
        connector: &connector,
        configuration: &configuration,
    };

    let (mut harness, _) = DaemonHarness::start_fast_with(
        |state_path, _user_space, fixture| {
            common::fast_fixture::register_workflow_bundles(state_path, fixture)?;
            let (bundle, _, _) = signed_bundle::install_signed_test_bundle_with_guest_admission(
                state_path,
                true,
                false,
                &fixture.publisher,
                &artifacts,
            );
            common::fast_fixture::register_presigned_fixture_bundle(
                state_path,
                "synthetic-external",
                &bundle,
                fixture,
            )
        },
        |_| {},
    )
    .await
    .expect("daemon must admit signed external adapter bundle");

    let manifest = harness
        .state_path
        .join("synthetic-external/.ryeos/manifest.yaml");
    let signed_before = std::fs::read(&manifest).expect("signed fixture manifest");
    assert!(
        String::from_utf8_lossy(&signed_before).contains("exact_activation_reconciliation"),
        "fixture manifest lost external lifecycle capabilities"
    );

    harness
        .kill_daemon()
        .await
        .expect("kill exact daemon process");
    harness
        .respawn_with(|_| {})
        .await
        .expect("restart with retained signed adapter bundle");
    assert_eq!(
        std::fs::read(&manifest).expect("retained fixture manifest"),
        signed_before,
        "restart must retain the exact signed adapter manifest"
    );
}

/// Exact public launch coordinates, not a synthesized capture authority.
struct RetainedRuntimeProducer {
    chain_root_id: String,
    thread_id: String,
}

impl RetainedRuntimeProducer {
    fn capture_parameters(&self) -> Value {
        json!({
            "chain_root_id": self.chain_root_id,
            "thread_id": self.thread_id,
            "recipe_binding": retained_runtime_producer::RECIPE_BINDING,
            "product_name": retained_runtime_producer::PRODUCT_NAME,
        })
    }
}

/// Reusable public producer launch for the subsequent joined daemon fixture.
/// The project must already carry the exact signed recipe/source it will use.
async fn run_retained_runtime_producer(
    harness: &DaemonHarness,
    project: &Path,
) -> anyhow::Result<RetainedRuntimeProducer> {
    let (status, response) = harness
        .post_json(
            "/execute",
            json!({
                "item_ref": retained_runtime_producer::PRODUCER_REF,
                "ref_bindings": {},
                "project_path": project,
                "parameters": {},
                "execution_policy": ExecutionPolicy::local_pinned_capture(ExecutionResponse::Wait)
                    .exclude_operator_vault(),
            }),
        )
        .await?;
    anyhow::ensure!(
        status.is_success(),
        "producer dispatch failed: {status}: {response}"
    );
    anyhow::ensure!(
        response.pointer("/result/success") == Some(&json!(true))
            && response.pointer("/thread/status") == Some(&json!("completed")),
        "producer did not complete: {response}"
    );
    let thread = response.get("thread").context("producer thread envelope")?;
    let thread_id = thread["thread_id"]
        .as_str()
        .context("producer thread id")?
        .to_owned();
    let chain_root_id = thread["chain_root_id"]
        .as_str()
        .context("producer chain root")?
        .to_owned();
    anyhow::ensure!(
        thread_id == chain_root_id,
        "return-only producer unexpectedly continued"
    );
    ryeos_runtime::validate_runtime_thread_id(&thread_id).map_err(anyhow::Error::msg)?;
    Ok(RetainedRuntimeProducer {
        chain_root_id,
        thread_id,
    })
}

async fn capture_retained_runtime(
    harness: &DaemonHarness,
    producer: &RetainedRuntimeProducer,
) -> anyhow::Result<Value> {
    let (status, response) = harness
        .post_execute(
            "service:external-content/capture-product",
            ".",
            producer.capture_parameters(),
        )
        .await?;
    anyhow::ensure!(
        status.is_success(),
        "product capture failed: {status}: {response}"
    );
    let captured = response
        .get("result")
        .context("product capture result")?
        .clone();
    anyhow::ensure!(
        captured["state"] == "captured",
        "product was not captured: {captured}"
    );
    Ok(captured)
}

/// This fixture deliberately has no consumer relationship: it proves retained
/// input capture only. The joined worker fixture must pass the shared complete
/// recipe source to `write_retained_runtime_producer`, not substitute this one.
const RETAINED_RUNTIME_CAPTURE_RECIPE: &str = r#"category: fixtures
version: "1.0.0"
description: Exact bounded prebuilt input capture; not compiler production
build_products:
  schema: ryeos.build_products.v1
  output_roots: []
  products:
    - name: auxiliary
      source: {kind: retained_project}
      path: products/external-runtime
      shape: tree
      storage: content
      required: true
      bounds:
        maximum_entries: 2
        maximum_depth: 2
        maximum_file_bytes: 32768
        maximum_total_bytes: 32768
product_relationships:
  schema: ryeos.product_relationships.v1
  relationships: []
"#;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires current populated signed core/standard daemon test artifacts"]
async fn public_retained_runtime_capture_uses_real_pinned_producer() -> anyhow::Result<()> {
    let (mut harness, fixture) = DaemonHarness::start_fast().await?;
    harness.retain_evidence_on_drop(true);
    let mut project = tempfile::tempdir()?;
    project.disable_cleanup(true);
    eprintln!(
        "retained producer fixture: node={}, project={}",
        harness.state_path.display(),
        project.path().display()
    );
    // This existing finite, credential-free executable is retained, not run.
    // A joined caller supplies its actual prebuilt candidate runtime instead.
    let runtime_bytes = STANDARD.decode(
        include_str!("../../../../tests/e2e/environment-products/runtime-program.b64")
            .split_whitespace()
            .collect::<String>(),
    )?;
    anyhow::ensure!(
        runtime_bytes.len() <= 32768,
        "prebuilt fixture exceeds its recipe"
    );
    retained_runtime_producer::write_retained_runtime_producer(
        project.path(),
        &fixture.publisher,
        RETAINED_RUNTIME_CAPTURE_RECIPE,
        &runtime_bytes,
    )?;
    let producer = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        run_retained_runtime_producer(&harness, project.path()),
    )
    .await
    .context("producer observation timed out; retain state, do not relaunch")??;
    eprintln!(
        "retained producer: root={}, thread={}",
        producer.chain_root_id, producer.thread_id
    );

    // Deliberately invalidate the live locator after the exact producer has
    // completed. Public capture must select its retained snapshot, not re-read
    // this input or claim these replacement bytes as the produced runtime.
    std::fs::write(
        project.path().join(retained_runtime_producer::INPUT_PATH),
        b"not the retained runtime",
    )?;
    let captured = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        capture_retained_runtime(&harness, &producer),
    )
    .await
    .context("capture observation timed out; retain exact producer state")??;
    let evidence: ProductCaptureEvidence = serde_json::from_value(captured["evidence"].clone())?;
    evidence.validate()?;
    assert_eq!(
        evidence.owner_principal,
        format!("fp:{}", fixture.user_fp())
    );
    assert_eq!(
        captured["coordinate_id"],
        ryeos_state::external_content::products::publication::ProductCaptureCoordinate::from_evidence(
            &evidence,
        )?
        .coordinate_id()?
    );
    let witness_hash = captured["witness_hash"]
        .as_str()
        .context("capture must return an exact witness hash")?;
    anyhow::ensure!(
        witness_hash.len() == 64
            && witness_hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "capture witness hash is not canonical"
    );
    eprintln!(
        "retained-runtime-capture: {}",
        json!({
            "chain_root_id": evidence.chain_root_id,
            "thread_id": evidence.thread_id,
            "owner_principal": evidence.owner_principal,
            "capsule_hash": evidence.admitted_launch_capsule_hash,
            "producer": evidence.producer,
            "result_snapshot_hash": evidence.result_project_snapshot_hash,
            "coordinate_id": captured["coordinate_id"],
            "witness_hash": witness_hash,
            "manifest_hash": evidence.manifest_hash,
        })
    );
    assert_eq!(evidence.chain_root_id, producer.chain_root_id);
    assert_eq!(evidence.thread_id, producer.thread_id);
    assert_eq!(evidence.producer, evidence.root_producer);
    assert_eq!(
        evidence.producer.canonical_ref,
        retained_runtime_producer::PRODUCER_REF
    );
    assert_eq!(evidence.recipe_ref, retained_runtime_producer::RECIPE_REF);
    assert_eq!(
        evidence.recipe_binding,
        retained_runtime_producer::RECIPE_BINDING
    );
    assert_eq!(
        evidence.declaration.name,
        retained_runtime_producer::PRODUCT_NAME
    );
    assert_eq!(evidence.workspace_output_capture_hash, None);
    assert_eq!(evidence.producer_partition_identity, None);
    assert_eq!(evidence.total_bytes, runtime_bytes.len() as u64);
    assert_eq!(evidence.entry_count, 2);
    assert_eq!(captured["idempotent"], false);

    // Pure expected-content calculation only: no CAS publication and no
    // manufactured ProductCaptureEvidence. The signed witness comes solely
    // from the public capture owner above.
    let expected_manifest = ryeos_state::objects::ExternalContentManifestObject {
        schema: ryeos_state::objects::EXTERNAL_CONTENT_TREE_SCHEMA.into(),
        kind: ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND.into(),
        entries: vec![
            ryeos_state::objects::ExternalContentManifestEntry {
                path: "bin".into(),
                kind: ryeos_state::objects::ExternalContentManifestEntryKind::Dir,
                mode: None,
                blob_hash: None,
                size: None,
                target: None,
            },
            ryeos_state::objects::ExternalContentManifestEntry {
                path: "bin/codex".into(),
                kind: ryeos_state::objects::ExternalContentManifestEntryKind::File,
                mode: Some(0o755),
                blob_hash: Some(lillux::sha256_hex(&runtime_bytes)),
                size: Some(runtime_bytes.len() as u64),
                target: None,
            },
        ],
        entry_count: 2,
        total_bytes: runtime_bytes.len() as u64,
    };
    expected_manifest.validate()?;
    assert_eq!(evidence.manifest_kind, expected_manifest.kind);
    assert_eq!(
        evidence.manifest_hash,
        ryeos_state::objects::canonical_value_digest(&serde_json::to_value(&expected_manifest)?)?,
    );

    // Exact point-read of the returned producer, never a thread-list scan.
    let (status, response) = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        harness.post_execute(
            "service:threads/get",
            ".",
            json!({"thread_id": producer.thread_id}),
        ),
    )
    .await
    .context("exact producer point read timed out")??;
    anyhow::ensure!(
        status.is_success(),
        "producer point read failed: {status}: {response}"
    );
    let thread = response
        .pointer("/result/thread")
        .context("producer exact thread detail")?;
    assert_eq!(thread["thread_id"], producer.thread_id);
    assert_eq!(thread["chain_root_id"], producer.chain_root_id);
    assert_eq!(thread["status"], "completed");
    assert_eq!(thread["item_ref"], retained_runtime_producer::PRODUCER_REF);
    assert_eq!(thread["requested_by"], evidence.owner_principal);
    assert_eq!(
        thread["admitted_launch_capsule_hash"],
        evidence.admitted_launch_capsule_hash
    );
    assert_eq!(
        thread["result_project_snapshot_hash"],
        evidence.result_project_snapshot_hash
    );
    let project_authority: ryeos_state::objects::ExecutionProjectAuthority =
        serde_json::from_value(thread["project_authority"].clone())?;
    match project_authority {
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            base_snapshot_hash,
            snapshot_hash,
            ..
        } => {
            assert_eq!(
                base_snapshot_hash,
                evidence.root_producer.producer_project_snapshot_hash
            );
            assert_eq!(
                snapshot_hash,
                evidence.producer.producer_project_snapshot_hash
            );
        }
        _ => anyhow::bail!("producer did not retain pinned project authority"),
    }

    // Repeat the idempotent capture operation, not the accepted producer launch.
    let repeated = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        capture_retained_runtime(&harness, &producer),
    )
    .await
    .context("repeat capture observation timed out; retain exact producer state")??;
    assert_eq!(repeated["idempotent"], true);
    for field in ["coordinate_id", "witness_hash", "evidence"] {
        assert_eq!(repeated[field], captured[field], "capture changed {field}");
    }
    assert_eq!(
        std::fs::read(project.path().join(retained_runtime_producer::INPUT_PATH))?,
        b"not the retained runtime"
    );
    harness.kill_daemon().await?;
    harness.retain_evidence_on_drop(false);
    project.disable_cleanup(false);
    Ok(())
}

/// The `graph_replay` row of the real `ryeos node doctor` for this daemon's
/// node, the check an operator runs.
fn doctor_graph_replay_row(harness: &DaemonHarness) -> Value {
    let output = std::process::Command::new(common::ryeos_binary())
        .args([
            "node",
            "doctor",
            "--no-bundles",
            "--json",
            "--app-root",
            harness.state_path.to_str().expect("utf-8 app root"),
        ])
        .env("RYEOS_APP_ROOT", &harness.state_path)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", harness.user_space.path())
        .env("NO_COLOR", "1")
        .output()
        .expect("spawn ryeos node doctor");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "doctor printed no JSON ({error}): stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    report["checks"]
        .as_array()
        .expect("doctor checks")
        .iter()
        .find(|row| row["name"] == "graph_replay")
        .unwrap_or_else(|| panic!("doctor has no graph_replay row: {report:#}"))
        .clone()
}

async fn production_service(
    harness: &impl QualificationEndpoint,
    item_ref: &str,
    parameters: Value,
) -> anyhow::Result<Value> {
    let (status, response) = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        harness.post_execute(item_ref, parameters),
    )
    .await
    .with_context(|| {
        format!("{item_ref} observation timed out; retain state, do not relaunch")
    })??;
    anyhow::ensure!(
        status.is_success(),
        "{item_ref} failed: {status}: {response}"
    );
    response
        .get("result")
        .cloned()
        .context("public service result")
}

/// Exercise realization admission before managed effect lookup on an actual
/// daemon, using the existing small workspace-output producer fixture. This
/// does not repeat the completed Codex runtime producer or qualify a guest.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires current populated signed core/standard daemon test artifacts"]
async fn recorded_managed_realization_replays_after_daemon_restart() -> anyhow::Result<()> {
    use ryeos_runtime::callback_contract::{
        RuntimeDispatchEffectClass, RuntimeDispatchEvidence, RuntimeDispatchPublication,
        RuntimeDispatchSource,
    };

    let (mut harness, fixture) = DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            common::fast_fixture::register_workflow_bundles(state_path, fixture)?;
            let path = state_path.join(".ryeos/node/policies/isolation.yaml");
            let mut document: Value = serde_yaml::from_str(
                &lillux::signature::strip_signature_lines(&std::fs::read_to_string(&path)?),
            )?;
            let document_policy: ryeos_engine::isolation::IsolationPolicyDocument =
                serde_json::from_value(document["policy"].clone())?;
            let mut isolation = document_policy
                .into_selected_policy()
                .map_err(anyhow::Error::msg)?;
            anyhow::ensure!(
                !isolation.trusted_process_group_sessions,
                "unexpected trusted fixture"
            );
            isolation.mode = ryeos_engine::isolation::IsolationMode::Enforce;
            isolation.backend = Some(ryeos_isolation_protocol::IsolationBackendSelection {
                bundle: "core".into(),
                implementation: "linux-lillux".into(),
            });
            isolation.filesystem.proc_filesystem =
                ryeos_isolation_protocol::IsolationProcFilesystem::PidNamespace;
            isolation.network.mode = ryeos_engine::isolation::IsolationNetworkMode::Isolated;
            isolation.network.runtime_files.clear();
            ryeos_engine::isolation::IsolationRuntime::validate_policy(&isolation)?;
            document["policy"] = serde_json::to_value(
                ryeos_engine::isolation::IsolationPolicyDocument::from_selected_policy(isolation),
            )?;
            // Disposable node setup, before bootstrap seals its signed policy.
            // No installed policy or process-scope requirement is weakened.
            std::fs::write(
                &path,
                lillux::signature::sign_content_at(
                    &serde_yaml::to_string(&document)?,
                    &fixture.node,
                    "#",
                    None,
                    common::fast_fixture::FAST_FIXTURE_TIME,
                ),
            )?;
            Ok(())
        },
        |_| {},
    )
    .await?;
    harness.retain_evidence_on_drop(true);
    let mut project = tempfile::tempdir()?;
    project.disable_cleanup(true);
    eprintln!(
        "managed replay fixture: node={}, project={}",
        harness.state_path.display(),
        project.path().display()
    );
    for (relative, source) in [
        (
            "graphs/test/two-products.yaml",
            include_str!(
                "../../../../tests/e2e/environment-products/project/.ryeos/graphs/test/two-products.yaml"
            ),
        ),
        (
            "graphs/test/recorded-producer.yaml",
            include_str!(
                "../../../../tests/e2e/environment-products/project/.ryeos/graphs/test/recorded-producer.yaml"
            ),
        ),
        (
            "config/test/two-products.yaml",
            include_str!(
                "../../../../tests/e2e/environment-products/project/.ryeos/config/test/two-products.yaml"
            ),
        ),
        (
            "tools/test/produce.yaml",
            include_str!(
                "../../../../tests/e2e/environment-products/project/.ryeos/tools/test/produce.yaml"
            ),
        ),
    ] {
        let path = project.path().join(".ryeos").join(relative);
        std::fs::create_dir_all(path.parent().context("fixture definition parent")?)?;
        std::fs::write(
            path,
            lillux::signature::sign_content(source, &fixture.publisher, "#", None),
        )?;
    }

    let mut prior: Option<(Value, RuntimeDispatchEvidence)> = None;
    for pass in 0..2 {
        let launch_id = [
            "L-f87889391aeb628e19d2cf0ab3444301",
            "L-f87889391aeb628e19d2cf0ab3444302",
        ][pass];
        let (status, accepted) = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            harness.post_json("/execute", json!({
                "launch_id": launch_id,
                "item_ref": "graph:test/recorded-producer",
                "ref_bindings": {}, "project_path": project.path(), "parameters": {},
                "execution_policy": ExecutionPolicy::local_pinned_capture(ExecutionResponse::Accepted)
                    .exclude_operator_vault(),
            })),
        ).await.context("managed probe acceptance uncertain; retain launch id, never relaunch")??;
        anyhow::ensure!(
            status == reqwest::StatusCode::ACCEPTED,
            "managed probe refused: {status}: {accepted}"
        );
        assert_eq!(accepted["launch_id"], launch_id);
        let root = accepted["thread_id"]
            .as_str()
            .context("accepted probe root")?
            .to_owned();
        eprintln!("managed replay accepted: launch_id={launch_id}, root={root}, pass={pass}");
        let detail = tokio::time::timeout(std::time::Duration::from_secs(90), async {
            loop {
                let response =
                    production_service(&harness, "service:threads/get", json!({"thread_id":root}))
                        .await?;
                let thread = response.get("thread").context("exact probe thread")?;
                let status = thread["status"].as_str().context("probe thread status")?;
                if ryeos_state::objects::ThreadStatus::from_str_lossy(status)
                    .is_some_and(|status| status.is_terminal())
                {
                    return Ok::<_, anyhow::Error>(response);
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .context("accepted managed probe did not settle; inspect retained root, never retry")??;
        let thread = detail.get("thread").context("terminal probe thread")?;
        let receipts = production_service(
            &harness,
            "service:threads/receipts",
            json!({"thread_id":root}),
        )
        .await?;
        let chain =
            production_service(&harness, "service:threads/chain", json!({"thread_id":root}))
                .await?;
        // Test-only observation of this exact parent's operational launch
        // links. The public continuation chain is not a child-process
        // inventory: a dispatched managed child has its own chain root. The
        // links are read while the daemon is stopped; it restarts at once,
        // with all node state kept, after authoritative completion. Both
        // passes restart it, so the loop's closing stop acts on a live
        // daemon.
        harness.kill_daemon().await?;
        let linked_children = ordinary_linked_children(&harness.state_path, &root);
        harness.respawn_with(|_| {}).await?;
        eprintln!(
            "managed replay evidence: {}",
            json!({
                "pass":pass, "launch_id":launch_id, "detail":detail, "receipts":receipts, "chain":chain,
                "managed_children":linked_children,
            })
        );
        assert_eq!(thread["status"], "completed");
        assert_eq!(thread["thread_id"], root);
        assert_eq!(thread["chain_root_id"], root);
        let authority: ryeos_state::objects::ExecutionProjectAuthority =
            serde_json::from_value(thread["project_authority"].clone())?;
        let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            base_snapshot_hash,
            ..
        } = authority
        else {
            anyhow::bail!("managed probe lost its pinned generation")
        };
        let result = detail
            .pointer("/result/result/result")
            .context("authored graph return")?;
        let products = ryeos_state::external_content::products::accepted_result::ProductBuildAcceptedResult::from_value(result)?;
        assert_eq!(products.producer_ref, "graph:test/two-products");
        assert_eq!(
            products
                .products
                .iter()
                .map(|product| product.product_name.as_str())
                .collect::<Vec<_>>(),
            vec!["distribution", "runtime"]
        );
        assert!(
            products
                .products
                .iter()
                .all(|product| product.qualification_hash.is_none())
        );
        let nodes = receipts["receipts"].as_array().context("probe receipts")?;
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0]["node"], "produce");
        assert!(nodes[0]["error"].is_null());
        let dispatch: RuntimeDispatchEvidence =
            serde_json::from_value(nodes[0]["dispatch"].clone())?;
        dispatch.validate()?;
        assert_eq!(dispatch.effect_class, RuntimeDispatchEffectClass::Recorded);
        assert!(dispatch.effect_identity.is_some());
        assert!(dispatch.record_hash.is_some());
        if let Some((first_detail, first_dispatch)) = &prior {
            assert_eq!(dispatch.source, RuntimeDispatchSource::EffectRecord);
            assert_eq!(
                dispatch.publication,
                RuntimeDispatchPublication::NotApplicable
            );
            assert_eq!(dispatch.action_digest, first_dispatch.action_digest);
            assert_eq!(dispatch.effect_identity, first_dispatch.effect_identity);
            assert_eq!(dispatch.record_hash, first_dispatch.record_hash);
            assert_eq!(dispatch.replayed_from, first_dispatch.record_hash);
            assert_eq!(
                result,
                first_detail
                    .pointer("/result/result/result")
                    .context("original graph return")?
            );
            let first_authority: ryeos_state::objects::ExecutionProjectAuthority =
                serde_json::from_value(first_detail["thread"]["project_authority"].clone())?;
            let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                base_snapshot_hash: first_base,
                ..
            } = first_authority
            else {
                anyhow::bail!("original probe lost its pinned generation")
            };
            assert_eq!(base_snapshot_hash, first_base);
            assert!(
                linked_children.is_empty(),
                "effect replay launched a managed child"
            );
            // No continuation is expected either. This is separate from the
            // exact-parent launch-link assertion above.
            assert!(
                chain["edges"]
                    .as_array()
                    .context("replay chain edges")?
                    .is_empty()
            );
            let threads = chain["threads"]
                .as_array()
                .context("replay chain threads")?;
            assert_eq!(threads.len(), 1);
            assert_eq!(threads[0]["thread_id"], root);
        } else {
            assert_eq!(dispatch.source, RuntimeDispatchSource::Executed);
            assert_eq!(dispatch.publication, RuntimeDispatchPublication::Inserted);
            assert_eq!(dispatch.replayed_from, None);
            assert_eq!(
                linked_children.len(),
                1,
                "first action must execute its managed producer"
            );
            let child = production_service(
                &harness,
                "service:threads/get",
                json!({"thread_id":linked_children[0]}),
            )
            .await?;
            assert_eq!(child["thread"]["status"], "completed");
            assert_eq!(child["thread"]["item_ref"], "graph:test/two-products");
            eprintln!("managed producer child evidence: {child}");
            // The daemon was restarted above, after confirmed completion, with
            // all node state and the unchanged source kept; the next pass is a
            // new equivalent action, not retry of uncertain work.
            prior = Some((detail, dispatch));
        }
    }
    harness.kill_daemon().await?;
    harness.retain_evidence_on_drop(false);
    project.disable_cleanup(false);
    Ok(())
}

/// Real workspace-output production of the published Codex bytes. The input
/// is large-content, not a large file smuggled through retained_project/small
/// CAS. This stops at product capture: no synthetic qualification, worker
/// launch, model invocation, network activation, or publication is included.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires exact predownloaded Codex, static producer artifact/hash and current populated bundles"]
async fn public_codex_runtime_production_captures_real_workspace_output() -> anyhow::Result<()> {
    use ryeos_state::external_content::products::{ProductSource, ProductStorage};
    use ryeos_state::objects::{
        ExternalContentManifestEntryKind, ExternalLargeContentManifestEntry,
        ExternalLargeContentManifestObject,
    };

    let input_path =
        PathBuf::from(std::env::var_os("RYEOS_TEST_PINNED_CODEX").context(
            "set RYEOS_TEST_PINNED_CODEX to the exact already-downloaded Codex executable",
        )?);
    let producer_path = PathBuf::from(
        std::env::var_os("RYEOS_TEST_CODEX_GUEST_RUNTIME_PRODUCER").context(
            "set RYEOS_TEST_CODEX_GUEST_RUNTIME_PRODUCER to the exact prebuilt static producer",
        )?,
    );
    let producer_sha256 = std::env::var("RYEOS_TEST_CODEX_GUEST_RUNTIME_PRODUCER_SHA256")
        .context("set the expected producer artifact SHA256 explicitly")?;
    let mut inputs = None;
    let (mut harness, fixture) = DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            common::fast_fixture::register_workflow_bundles(state_path, fixture)?;
            inputs = Some(codex_runtime_producer::prepare(
                &common::workspace_root(),
                state_path,
                fixture,
                &input_path,
                &producer_path,
                &producer_sha256,
                None,
            )?);
            Ok(())
        },
        |_| {},
    )
    .await?;
    let inputs = inputs.context("prepared exact production inputs")?;
    harness.retain_evidence_on_drop(true);
    let mut project = tempfile::tempdir()?;
    project.disable_cleanup(true);
    std::fs::create_dir(project.path().join(".ryeos"))?;
    // This exact caller coordinate survives an ambiguous HTTP acknowledgement.
    // There is one launch attempt; inspection never recovers IDs by list scan.
    let launch_id = "L-4bd4df404846f1d4a89ccab141c58d80";
    eprintln!(
        "Codex production node={}, project={}, launch_id={launch_id}",
        harness.state_path.display(),
        project.path().display()
    );

    let imported = production_service(
        &harness,
        "service:external-content/import",
        json!({
            "source": "filesystem", "root": codex_runtime_producer::IMPORT_ROOT,
            "path": "codex", "shape": "file", "storage": "large_content",
            "maximum_bytes": inputs.maximum_bytes, "expected_file_sha256": inputs.file_sha256,
        }),
    )
    .await?;
    assert_eq!(imported["manifest_hash"], inputs.input_manifest_hash);
    assert_eq!(
        imported["manifest_kind"],
        ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND
    );
    assert_eq!(imported["entry_count"], 1);
    assert_eq!(imported["total_bytes"], inputs.total_bytes);
    let bound = production_service(&harness, "service:external-content/bind", json!({
        "staging_id": imported["staging_id"], "request_digest": imported["request_digest"],
        "manifest_hash": imported["manifest_hash"],
        "consumer_ref": codex_runtime_producer::CONSUMER_REF, "consumer_kind": "installed_bundle",
    })).await?;
    assert_eq!(bound["manifest_hash"], inputs.input_manifest_hash);
    assert_eq!(bound["consumer_ref"], codex_runtime_producer::CONSUMER_REF);
    assert_eq!(bound["publisher_fingerprint"], fixture.publisher_fp());
    eprintln!("Codex runtime input binding: {bound}");

    let (status, accepted) = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        harness.post_json("/execute/launch", json!({
            "item_ref": codex_runtime_producer::PRODUCER_REF, "launch_id": launch_id,
            "ref_bindings": {}, "project_path": project.path(), "parameters": {},
            "execution_policy": ExecutionPolicy::local_pinned_capture(ExecutionResponse::Accepted)
                .exclude_operator_vault(),
        })),
    ).await.context("production acceptance timed out; inspect the retained launch_id, do not retry")??;
    anyhow::ensure!(
        status == reqwest::StatusCode::ACCEPTED,
        "producer was not accepted: {status}: {accepted}"
    );
    assert_eq!(accepted["status"], "accepted");
    assert_eq!(accepted["launch_id"], launch_id);
    let root_id = accepted["thread_id"]
        .as_str()
        .context("durable accepted root")?
        .to_owned();
    ryeos_runtime::validate_runtime_thread_id(&root_id).map_err(anyhow::Error::msg)?;
    eprintln!("Codex runtime producer accepted: launch_id={launch_id}, root={root_id}");

    let thread = tokio::time::timeout(std::time::Duration::from_secs(420), async {
        loop {
            let result = production_service(
                &harness,
                "service:threads/get",
                json!({"thread_id": root_id}),
            )
            .await?;
            let thread = result.get("thread").context("exact producer point read")?;
            let status = thread["status"].as_str().context("producer status")?;
            if ryeos_state::objects::ThreadStatus::from_str_lossy(status)
                .is_some_and(|status| status.is_terminal())
            {
                return Ok::<_, anyhow::Error>(thread.clone());
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    })
    .await
    .context("accepted producer observation expired; retain root and launch_id without retry")??;
    let receipts = production_service(
        &harness,
        "service:threads/receipts",
        json!({"thread_id": root_id}),
    )
    .await?;
    // Keep the exact first failing operation, not only the terminal status.
    // This credential-free fixture's public receipt contains no secret inputs.
    eprintln!("Codex runtime producer terminal receipts: {receipts}");
    anyhow::ensure!(thread["status"] == "completed", "producer failed: {thread}");
    assert_eq!(thread["thread_id"], root_id);
    assert_eq!(thread["chain_root_id"], root_id);
    assert_eq!(thread["item_ref"], codex_runtime_producer::PRODUCER_REF);
    let capture_parameters = json!({
        "chain_root_id": root_id, "thread_id": root_id,
        "recipe_binding": "product_recipe", "product_name": "runtime",
    });
    let captured = production_service(
        &harness,
        "service:external-content/capture-product",
        capture_parameters.clone(),
    )
    .await?;
    anyhow::ensure!(
        captured["state"] == "captured",
        "product capture failed: {captured}"
    );
    assert_eq!(captured["idempotent"], false);
    let evidence: ProductCaptureEvidence = serde_json::from_value(captured["evidence"].clone())?;
    evidence.validate()?;
    assert_eq!(evidence.chain_root_id, root_id);
    assert_eq!(captured["coordinate_id"],
        ryeos_state::external_content::products::publication::ProductCaptureCoordinate::from_evidence(
            &evidence,
        )?.coordinate_id()?);
    anyhow::ensure!(
        captured["witness_hash"]
            .as_str()
            .is_some_and(lillux::valid_hash),
        "capture did not return a canonical retained witness hash"
    );
    assert_eq!(evidence.thread_id, root_id);
    assert_eq!(
        evidence.owner_principal,
        format!("fp:{}", fixture.user_fp())
    );
    assert_eq!(evidence.producer, evidence.root_producer);
    assert_eq!(
        evidence.producer.canonical_ref,
        codex_runtime_producer::PRODUCER_REF
    );
    assert_eq!(evidence.recipe_ref, codex_runtime_producer::RECIPE_REF);
    assert_eq!(evidence.recipe_binding, "product_recipe");
    assert_eq!(evidence.declaration.name, "runtime");
    assert_eq!(evidence.declaration.path, "products/codex-guest-runtime");
    assert_eq!(evidence.declaration.storage, ProductStorage::LargeContent);
    assert_eq!(
        evidence.declaration.source,
        ProductSource::WorkspaceOutput {
            root: "runtime".into()
        }
    );
    anyhow::ensure!(
        evidence
            .workspace_output_capture_hash
            .as_deref()
            .is_some_and(lillux::valid_hash),
        "real workspace-output capture missing"
    );
    anyhow::ensure!(
        evidence
            .producer_partition_identity
            .as_deref()
            .is_some_and(lillux::valid_hash),
        "real producer partition identity missing"
    );
    assert_eq!(evidence.total_bytes, inputs.total_bytes);
    assert_eq!(evidence.entry_count, 2);
    assert_eq!(
        thread["admitted_launch_capsule_hash"],
        evidence.admitted_launch_capsule_hash
    );
    assert_eq!(
        thread["result_project_snapshot_hash"],
        evidence.result_project_snapshot_hash
    );
    let authority: ryeos_state::objects::ExecutionProjectAuthority =
        serde_json::from_value(thread["project_authority"].clone())?;
    match authority {
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            base_snapshot_hash,
            snapshot_hash,
            ..
        } => {
            assert_eq!(
                base_snapshot_hash,
                evidence.root_producer.producer_project_snapshot_hash
            );
            assert_eq!(
                snapshot_hash,
                evidence.producer.producer_project_snapshot_hash
            );
        }
        _ => anyhow::bail!("production did not retain pinned project authority"),
    }

    // Read-only assertion against the exact manifest admitted by public import.
    // This creates no CAS object and manufactures no producer testimony.
    let cas = lillux::CasStore::new(harness.state_path.join(".ryeos/state/objects"));
    let imported_manifest =
        ryeos_state::objects::load_if_large_content_manifest(&cas, &inputs.input_manifest_hash)?
            .context("public import's retained manifest")?;
    assert_eq!(imported_manifest.entries.len(), 1);
    let mut executable = imported_manifest.entries[0].clone();
    assert_eq!(executable.path, "content");
    assert_eq!(
        executable.file_sha256.as_deref(),
        Some(inputs.file_sha256.as_str())
    );
    assert_eq!(executable.mode, Some(0o755));
    executable.path = "bin/codex".into();
    let expected = ExternalLargeContentManifestObject {
        schema: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA.into(),
        kind: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND.into(),
        entries: vec![
            ExternalLargeContentManifestEntry {
                path: "bin".into(),
                kind: ExternalContentManifestEntryKind::Dir,
                mode: None,
                blob_hash: None,
                file_sha256: None,
                size: None,
                chunk_size: None,
                chunk_hashes: vec![],
                target: None,
            },
            executable,
        ],
        entry_count: 2,
        total_bytes: inputs.total_bytes,
    };
    expected.validate()?;
    assert_eq!(evidence.manifest_kind, expected.kind);
    assert_eq!(
        evidence.manifest_hash,
        ryeos_state::objects::canonical_value_digest(&expected.to_value()?)?
    );
    let retained =
        ryeos_state::objects::load_if_large_content_manifest(&cas, &evidence.manifest_hash)?
            .context("captured runtime manifest")?;
    assert_eq!(retained, expected);
    assert!(
        !project.path().join("products").exists(),
        "producer wrote outside its private generation"
    );

    let repeated = production_service(
        &harness,
        "service:external-content/capture-product",
        capture_parameters,
    )
    .await?;
    assert_eq!(repeated["idempotent"], true);
    for field in ["coordinate_id", "witness_hash", "evidence"] {
        assert_eq!(repeated[field], captured[field]);
    }
    let nodes = receipts["receipts"]
        .as_array()
        .context("producer graph node receipts")?;
    assert_eq!(receipts["thread_id"], root_id);
    assert_eq!(
        nodes.len(),
        1,
        "only the producer action emits a receipt; return completion is proved by the terminal root"
    );
    let produce = nodes
        .iter()
        .filter(|node| node["node"] == "produce")
        .collect::<Vec<_>>();
    assert_eq!(
        produce.len(),
        1,
        "producer must execute exactly one admitted action"
    );
    assert!(nodes.iter().all(|node| node["error"].is_null()));
    let dispatch: ryeos_runtime::callback_contract::RuntimeDispatchEvidence =
        serde_json::from_value(produce[0]["dispatch"].clone())?;
    dispatch.validate()?;
    assert_eq!(
        dispatch.source,
        ryeos_runtime::callback_contract::RuntimeDispatchSource::Executed
    );
    assert_eq!(
        dispatch.effect_class,
        ryeos_runtime::callback_contract::RuntimeDispatchEffectClass::Live
    );
    assert_eq!(
        dispatch.publication,
        ryeos_runtime::callback_contract::RuntimeDispatchPublication::NotApplicable
    );
    assert_eq!(dispatch.effect_identity, None);
    assert_eq!(dispatch.record_hash, None);
    eprintln!(
        "Codex runtime production/capture evidence: {}",
        json!({
            "launch_id": launch_id, "thread": thread, "capture": captured, "receipts": receipts,
            "input_binding_hash": bound["binding_hash"], "producer_sha256": inputs.producer_sha256,
            "executed_actions": 1, "effect_record_actions": 0,
            "provider_model_invocation_requested": false, "producer_network_policy": "isolated",
            "qualification_claimed": false, "worker_started": false,
        })
    );
    harness.kill_daemon().await?;
    harness.retain_evidence_on_drop(false);
    project.disable_cleanup(false);
    Ok(())
}
