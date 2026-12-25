//! The ordinary external-execution fixture: a real daemon, a local HTTPS
//! channel relay, a retained-runtime producer and a consumer project, shared by
//! the daemon test binaries that run ordinary external Tools. Include beside
//! the support modules the includer names; the items below use the includer's
//! own imports.

#![allow(dead_code, unused_imports)]

use crate::*;

pub fn artifact(directory: &Path, name: &str) -> PathBuf {
    let path = directory.join(name);
    assert!(
        path.is_file(),
        "missing exact synthetic test artifact {}",
        path.display()
    );
    path
}

/// Fixture-only outer TLS termination for DaemonHarness's HTTP listener. The
/// relay transports exact channel bodies to the real daemon routes; it cannot
/// mint occurrence authentication, Ready, Release or journal observations.
/// This does not qualify production listener/TLS or native guest isolation.
pub struct OrdinaryControllerRelay(pub tokio::task::JoinHandle<anyhow::Result<()>>);

impl Drop for OrdinaryControllerRelay {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl OrdinaryControllerRelay {
    pub fn start(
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

pub async fn ordinary_channel_relay(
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

pub struct OrdinaryPublicFixture {
    pub harness: DaemonHarness,
    pub project: tempfile::TempDir,
    pub provider: tempfile::TempDir,
    pub relay: OrdinaryControllerRelay,
    pub snapshot_hash: String,
    /// Owns the authored bundle root and staged trees the node reads; they
    /// must outlast every run.
    pub guest: Option<recorded_guest::RecordedGuest>,
}

/// The name the ordinary consumer's checkout declares; its project identity
/// is this name under the owner the node resolves for the calling key.
pub const ORDINARY_PROJECT_NAME: &str = "ordinary-external-project";

pub async fn prepare_public_ordinary_fixture(
    recorded: bool,
) -> anyhow::Result<OrdinaryPublicFixture> {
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
    // The recorded variant runs under the enforced local class and selects a
    // guest runtime the daemon qualified itself; the live variant keeps the
    // unconfined class and the binding's first signing.
    let guest_flow = if recorded {
        let flow = recorded_guest::RecordedGuest::prepare()?;
        common::process_scopes::hand_over(provider.path())?;
        Some(flow)
    } else {
        None
    };
    let binding_parts = std::cell::RefCell::new(None);
    let setup = |state: &Path, fixture: &common::fast_fixture::FastFixture| -> anyhow::Result<()> {
        common::fast_fixture::register_workflow_bundles(state, fixture)?;
        let (_, parts) = ordinary_direct::install_before_start(
            state,
            fixture,
            &artifacts,
            ordinary_direct::EndpointInputs {
                transport: &transport,
                tls_roots_der_base64: &roots,
                credential_generation: &generation,
                credential_sha256: &lillux::sha256_hex(credential.as_bytes()),
                provider_state_root: &provider_state_path,
            },
        )?;
        *binding_parts.borrow_mut() = Some(parts);
        if let Some(flow) = &guest_flow {
            flow.author_before_start(state, fixture)?;
        }
        // Reuse normal signed node-config admission before the existing
        // test-only vault provisioner; no raw reserved vault key is authored.
        let trust = ryeos_engine::trust::TrustStore::load_node_registry(state)?;
        let loader = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
            app_root: state,
            trust_store: &trust,
        };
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
            config
                .external_execution
                .iter()
                .map(|binding| format!("{binding:?}").chars().take(200).collect::<String>())
                .collect::<Vec<_>>()
        );
        ryeos_app::node_config::sections::external_execution::provision_installed_test_placement_credential(
            state, &config.external_execution[0], credential)
    };
    let (mut harness, fixture) = if recorded {
        DaemonHarness::start_fast_standard_local_with(
            |state, _user, fixture| setup(state, fixture),
            |_| {},
        )
        .await?
    } else {
        DaemonHarness::start_fast_with(|state, _user, fixture| setup(state, fixture), |_| {})
            .await?
    };
    harness.retain_evidence_on_drop(true);
    if let Some(flow) = &guest_flow {
        // The daemon qualifies the guest runtime through its public services;
        // the binding is then signed again with that answer and the node
        // restarts to read it.
        let parts = binding_parts.borrow_mut().take().context("binding parts")?;
        flow.qualify_and_restart(&mut harness, &fixture, &parts)
            .await?;
    }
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
        "service:external-content/import-retained-product",
        json!({
            "witness_hash":captured["witness_hash"],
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
        "service:external-content/bind-project-product",
        json!({
            "staging_id":imported["staging_id"], "request_digest":imported["request_digest"],
            "manifest_hash":imported["manifest_hash"],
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
        guest: guest_flow,
    })
}

pub fn ordinary_linked_children(state: &Path, root: &str) -> Vec<String> {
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

pub fn ordinary_lifecycle_contacts(provider: &Path) -> anyhow::Result<Vec<u8>> {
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

pub fn verify_ordinary_chain(chain: &Value, root: &str, children: &[String]) -> anyhow::Result<()> {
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

/// One recorded launch observed through the daemon's services: its terminal
/// detail, dispatch evidence, public chain and root thread. Its launch links
/// are read from the stopped node by the caller.
pub async fn ordinary_recorded_pass(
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
pub async fn ordinary_recorded_pass_of(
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
        // A failed run names the thread holding its reason in its own text;
        // that thread need not be a child of the graph root, so read it by
        // the name the failure gave.
        let failure = detail.to_string();
        let mut named = Vec::new();
        for (at, _) in failure.match_indices("diagnostics of thread ") {
            let id: String = failure[at + "diagnostics of thread ".len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect();
            if !id.is_empty() && !named.contains(&id) {
                named.push(id);
            }
        }
        // The run's start recheck reads the product owner's grant file from
        // the daemon's authorized-keys directory; say what that directory
        // holds, wherever it sits under the state path.
        let requested_by = detail["thread"]["requested_by"].as_str().unwrap_or("");
        let owner_file = format!("{}.toml", requested_by.trim_start_matches("fp:"));
        let search_root = fixture
            .harness
            .state_path
            .parent()
            .map_or_else(|| fixture.harness.state_path.clone(), Path::to_path_buf);
        eprintln!(
            "recorded external node config at {}: {}",
            fixture.harness.state_path.display(),
            std::fs::read_to_string(
                fixture
                    .harness
                    .state_path
                    .join(ryeos_engine::AI_DIR)
                    .join("node/config.yaml")
            )
            .unwrap_or_else(|error| format!("unreadable: {error}"))
        );
        let mut stack = vec![(search_root, 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if name == "authorized_keys" {
                    let held: Vec<String> = std::fs::read_dir(&path)
                        .map(|read| {
                            read.flatten()
                                .map(|file| file.file_name().to_string_lossy().into_owned())
                                .collect()
                        })
                        .unwrap_or_default();
                    eprintln!(
                        "recorded external authorized keys at {}: owner grant {owner_file} present={} holds {held:?}",
                        path.display(),
                        held.contains(&owner_file),
                    );
                } else if depth < 8
                    && name != "objects"
                    && name != "cache"
                    && path.is_dir()
                    && !path.is_symlink()
                {
                    stack.push((path, depth + 1));
                }
            }
        }
        for id in &named {
            for service in ["service:threads/get", "service:threads/diagnostics"] {
                let answer =
                    production_service(&fixture.harness, service, json!({"thread_id": id})).await;
                eprintln!("recorded external named thread {service} {id}: {answer:?}");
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

/// Exact public launch coordinates, not a synthesized capture authority.
pub struct RetainedRuntimeProducer {
    pub chain_root_id: String,
    pub thread_id: String,
}

impl RetainedRuntimeProducer {
    pub fn capture_parameters(&self) -> Value {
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
pub async fn run_retained_runtime_producer(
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

pub async fn capture_retained_runtime(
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
pub const RETAINED_RUNTIME_CAPTURE_RECIPE: &str = r#"category: fixtures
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

/// The `graph_replay` row of the real `ryeos node doctor` for this daemon's
/// node, the check an operator runs.
pub fn doctor_graph_replay_row(harness: &DaemonHarness) -> Value {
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

/// The guest runtime the recorded variant has the daemon qualify. It needs the
/// feature that publishes qualifications; without it the recorded variant
/// cannot be built.
#[cfg(all(unix, feature = "handoff-test-support"))]
pub mod recorded_guest {
    use super::*;
    use crate::guest_runtime_flow::GuestFlow;

    pub struct RecordedGuest(GuestFlow);

    impl RecordedGuest {
        pub fn prepare() -> anyhow::Result<Self> {
            let flow = GuestFlow::prepare()?;
            flow.hand_over_staged()?;
            Ok(Self(flow))
        }

        pub fn author_before_start(
            &self,
            state: &Path,
            fixture: &common::fast_fixture::FastFixture,
        ) -> anyhow::Result<()> {
            self.0.author_before_start(state, fixture)
        }

        /// Qualify the guest tree on the running node, stop it, sign the
        /// placement binding again with the answer and start it again.
        pub async fn qualify_and_restart(
            &self,
            harness: &mut DaemonHarness,
            fixture: &common::fast_fixture::FastFixture,
            parts: &ordinary_direct::BindingParts,
        ) -> anyhow::Result<()> {
            let qualified = self.0.qualify(harness, fixture).await?;
            harness.kill_daemon().await?;
            ordinary_direct::reauthor_binding_with_qualification(
                &harness.state_path,
                fixture,
                parts,
                &ordinary_direct::GuestRuntimeSelection {
                    guest_runtime_manifest_hash: qualified.guest_runtime_manifest_hash,
                    attestation_hash: qualified.attestation_hash,
                    owner_principal: qualified.owner_principal,
                    policy_ref: qualified.policy_ref,
                    required_claims: qualified.required_claims,
                },
            )?;
            harness.respawn_with(|_| {}).await
        }
    }
}

#[cfg(not(all(unix, feature = "handoff-test-support")))]
pub mod recorded_guest {
    use super::*;

    pub struct RecordedGuest;

    impl RecordedGuest {
        pub fn prepare() -> anyhow::Result<Self> {
            anyhow::bail!("the recorded ordinary fixture needs the handoff-test-support feature")
        }

        pub fn author_before_start(
            &self,
            _state: &Path,
            _fixture: &common::fast_fixture::FastFixture,
        ) -> anyhow::Result<()> {
            Ok(())
        }

        pub async fn qualify_and_restart(
            &self,
            _harness: &mut DaemonHarness,
            _fixture: &common::fast_fixture::FastFixture,
            _parts: &ordinary_direct::BindingParts,
        ) -> anyhow::Result<()> {
            anyhow::bail!("the recorded ordinary fixture needs the handoff-test-support feature")
        }
    }
}
