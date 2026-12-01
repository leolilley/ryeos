//! Two-daemon end-to-end proof of a remote run's live stream.
//!
//! ORIGIN (node A) holds its operator U1 and a second principal U2, and a
//! remote named `hosted`. HOSTED (node B) admits ORIGIN's node key as
//! `remote_node` for ORIGIN's site and admits U1 and U2 as `remote_principal`
//! grants bound to that site. U1 has delegated the transfer and execute
//! scopes to ORIGIN for HOSTED.
//!
//! `/execute/stream` on ORIGIN with HOSTED's site pushes, launches the item on
//! HOSTED in accepted mode and sends a stream descriptor first. The test then
//! plays the client: it signs each open of HOSTED's thread stream with U1's
//! key for HOSTED's audience and hands it to ORIGIN's relay route, which
//! co-signs it and relays HOSTED's frames tagged with HOSTED's site. The run
//! ends on ORIGIN's stream with the same result `POST /execute` returns.
//! Scenarios that drive HOSTED directly sign the way a compromised origin
//! could (a principal's signature co-signed by ORIGIN's node key).
//!
//! Run it under nextest (one process per test), or with `-- --test-threads 1`:
//! the tests start two daemons each and set up node policy in the test
//! process, where the native SQLite host's process-wide guard refuses a check
//! made while another thread installs or closes the native region.

use ryeosd::test_support as common;

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use lillux::crypto::SigningKey;
use serde_json::{Value, json};

use common::DaemonHarness;
use common::fast_fixture::FastFixture;

const HOSTED_REMOTE: &str = "hosted";
const TOOL: &str = "tool:ryeos/core/identity/public_key";
const TOOL_CAP: &str = "ryeos.execute.tool.ryeos/core/identity/public_key";
/// What U1 holds on HOSTED and lends ORIGIN: the transfer of the projectless
/// head and the item's launch.
const TARGET_SCOPES: &[&str] = &[
    TOOL_CAP,
    "ryeos.execute.service.objects/has",
    "ryeos.execute.service.objects/put",
    "ryeos.execute.service.system/push-head",
];
const RELAY_PATH: &str = "/remote/stream-relay";
const DESCRIPTOR_EVENT: &str = "remote_stream_descriptor";
const SUMMARY_EVENT: &str = "remote_execute_completed";
const RESULT_DESCRIPTOR_EVENT: &str = "remote_stream_result_descriptor";
const RESULT_FETCHED_EVENT: &str = "remote_stream_result_fetched";
const LAUNCH_RESULT_SCHEMA: &str = "ryeos-launch-result-attestation-v1";
const FRAME_TIMEOUT: Duration = Duration::from_secs(90);

fn hosted_node_key() -> SigningKey {
    SigningKey::from_bytes(&[181_u8; 32])
}

fn hosted_operator_key() -> SigningKey {
    SigningKey::from_bytes(&[182_u8; 32])
}

fn u2_key() -> SigningKey {
    SigningKey::from_bytes(&[183_u8; 32])
}

fn fingerprint(key: &SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.verifying_key())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn authorized_keys_dir(state_path: &Path) -> std::path::PathBuf {
    state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/auth/authorized_keys")
}

fn public_b64(key: &SigningKey) -> String {
    base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes())
}

fn sign_b64(key: &SigningKey, content_hash: &str) -> String {
    let signature = lillux::crypto::Signer::sign(key, content_hash.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(signature.to_bytes())
}

fn authorize_local_client(
    state_path: &Path,
    fixture: &FastFixture,
    key: &SigningKey,
    scopes: &[&str],
) -> Result<()> {
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &authorized_keys_dir(state_path),
        &fingerprint(key),
        &public_b64(key),
        &strings(scopes),
        "remote-stream-e2e-local",
        &fixture.node_fp(),
        &lillux::time::iso8601_now(),
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        &fixture.node,
        ryeos_node_runtime::identity::WildcardPolicy::Reject,
    )?;
    Ok(())
}

fn authorize_remote_node(
    state_path: &Path,
    fixture: &FastFixture,
    node: &SigningKey,
    site_id: &str,
) -> Result<()> {
    ryeos_node_runtime::identity::write_authorized_remote_node_key_toml(
        &authorized_keys_dir(state_path),
        &fingerprint(node),
        &public_b64(node),
        &[ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE.to_owned()],
        "remote-stream-e2e-origin-node",
        &fixture.node_fp(),
        &lillux::time::iso8601_now(),
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        site_id,
        &fixture.node,
    )?;
    Ok(())
}

fn authorize_remote_principal(
    state_path: &Path,
    fixture: &FastFixture,
    principal: &SigningKey,
    site_id: &str,
    scopes: &[&str],
) -> Result<()> {
    let identity_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/identity/private_key.pem");
    let identity = ryeos_node_runtime::identity::NodeIdentity::load(&identity_path)?;
    ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
        &authorized_keys_dir(state_path),
        &fingerprint(principal),
        &public_b64(principal),
        &strings(scopes),
        "remote-stream-e2e-principal",
        &fixture.node_fp(),
        &lillux::time::iso8601_now(),
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        &identity,
        ryeos_node_runtime::identity::WildcardPolicy::Reject,
        false,
        Some(site_id),
        false,
    )?;
    Ok(())
}

/// One server-sent event.
#[derive(Debug, Clone)]
struct Frame {
    event: String,
    data: Value,
    id: Option<i64>,
}

/// An SSE response read frame by frame.
struct Sse {
    response: reqwest::Response,
    buffer: Vec<u8>,
}

impl Sse {
    fn new(response: reqwest::Response) -> Self {
        Self {
            response,
            buffer: Vec::new(),
        }
    }

    /// The next frame; `None` at the end of the stream.
    async fn next(&mut self) -> Result<Option<Frame>> {
        loop {
            if let Some(end) = frame_end(&self.buffer) {
                let block: Vec<u8> = self.buffer.drain(..end).collect();
                if let Some(frame) = parse_frame(&block) {
                    return Ok(Some(frame));
                }
                continue;
            }
            let chunk = tokio::time::timeout(FRAME_TIMEOUT, self.response.chunk())
                .await
                .context("timed out waiting for a stream frame")??;
            match chunk {
                Some(chunk) => self.buffer.extend_from_slice(&chunk),
                None => return Ok(None),
            }
        }
    }

    /// Frames up to and including the first that `stop` accepts.
    async fn until(&mut self, mut stop: impl FnMut(&Frame) -> bool) -> Result<Vec<Frame>> {
        let mut frames = Vec::new();
        while let Some(frame) = self.next().await? {
            let done = stop(&frame);
            frames.push(frame);
            if done {
                return Ok(frames);
            }
        }
        bail!("stream ended before the expected frame: {frames:?}")
    }
}

fn frame_end(buffer: &[u8]) -> Option<usize> {
    let terminator = |at: usize| match (buffer.get(at), buffer.get(at + 1)) {
        (Some(b'\r'), Some(b'\n')) => Some(2),
        (Some(b'\n' | b'\r'), _) => Some(1),
        _ => None,
    };
    let mut at = 0;
    while at < buffer.len() {
        if let Some(first) = terminator(at) {
            if let Some(second) = terminator(at + first) {
                return Some(at + first + second);
            }
            at += first;
        } else {
            at += 1;
        }
    }
    None
}

fn parse_frame(block: &[u8]) -> Option<Frame> {
    let text = String::from_utf8_lossy(block);
    let mut event = String::new();
    let mut data = Vec::new();
    let mut id = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("event:") {
            event = rest.trim().to_owned();
        } else if let Some(rest) = line.strip_prefix("data:") {
            data.push(rest.strip_prefix(' ').unwrap_or(rest).to_owned());
        } else if let Some(rest) = line.strip_prefix("id:") {
            id = rest.trim().parse::<i64>().ok();
        }
    }
    if event.is_empty() {
        return None;
    }
    let data = data.join("\n");
    Some(Frame {
        event,
        data: serde_json::from_str(&data).unwrap_or(Value::String(data)),
        id,
    })
}

fn is_terminal(event: &str) -> bool {
    matches!(
        event,
        "thread_completed"
            | "thread_failed"
            | "thread_cancelled"
            | "thread_killed"
            | "thread_timed_out"
            | "thread_continued"
    )
}

/// The request a principal signs for one stream path on a node.
#[derive(Clone)]
struct SignedOpen {
    key_id: String,
    timestamp: String,
    nonce: String,
    signature: String,
}

impl SignedOpen {
    fn sign(key: &SigningKey, path: &str, audience: &str) -> Self {
        let timestamp = now().to_string();
        let nonce = format!("{:032x}", rand::random::<u128>());
        let content_hash = ryeos_request_signing::content_hash(
            "GET",
            path,
            &lillux::cas::sha256_hex(b""),
            &timestamp,
            &nonce,
            audience,
        );
        Self {
            key_id: format!("fp:{}", fingerprint(key)),
            timestamp,
            nonce,
            signature: sign_b64(key, &content_hash),
        }
    }

    fn json(&self) -> Value {
        json!({
            "key_id": self.key_id,
            "timestamp": self.timestamp,
            "nonce": self.nonce,
            "signature": self.signature,
        })
    }
}

struct Pair {
    origin: DaemonHarness,
    origin_fixture: FastFixture,
    hosted: DaemonHarness,
    hosted_fixture: FastFixture,
    http: reqwest::Client,
}

async fn start_pair() -> Result<Pair> {
    let origin_node = common::fast_fixture::node_signing_key();
    let u1 = common::fast_fixture::user_signing_key();
    let u2 = u2_key();
    let origin_site = format!("site:{}", fingerprint(&origin_node));
    let (origin, origin_fixture) = DaemonHarness::start_fast_with(
        |state_path, _, fixture| authorize_local_client(state_path, fixture, &u2, &[TOOL_CAP]),
        |_| {},
    )
    .await?;
    let (hosted, hosted_fixture) = DaemonHarness::start_fast_with_node_and_user_keys(
        hosted_node_key(),
        hosted_operator_key(),
        |state_path, _, fixture| {
            authorize_remote_node(state_path, fixture, &origin_node, &origin_site)?;
            authorize_remote_principal(state_path, fixture, &u1, &origin_site, TARGET_SCOPES)?;
            authorize_remote_principal(state_path, fixture, &u2, &origin_site, &[TOOL_CAP])?;
            Ok(())
        },
        |_| {},
    )
    .await?;
    let hosted_node = hosted_node_key();
    ryeos_api::remote::config::write_remote_pin(
        &origin.state_path,
        &origin_fixture.node,
        &ryeos_api::remote::config::RemoteConfig {
            name: HOSTED_REMOTE.to_owned(),
            url: Some(format!("http://{}", hosted.bind)),
            reachability: ryeos_api::remote::config::Reachability::Outbound,
            principal_id: format!("fp:{}", fingerprint(&hosted_node)),
            signing_key: format!("ed25519:{}", public_b64(&hosted_node)),
            site_id: hosted_fixture.site_id(),
            vault_fingerprint: "sha256:remote-stream-e2e-vault".to_owned(),
            ingest_ignore: None,
            project_bindings: HashMap::new(),
        },
        ryeos_api::remote::config::PinSource::DescriptorWithoutContact,
        None,
    )?;
    common::remote_delegation::store_operator_delegation(
        origin.bind,
        &origin_node,
        &u1,
        HOSTED_REMOTE,
        TARGET_SCOPES,
    )
    .await?;
    Ok(Pair {
        origin,
        origin_fixture,
        hosted,
        hosted_fixture,
        http: reqwest::Client::new(),
    })
}

impl Pair {
    fn hosted_audience(&self) -> String {
        format!("fp:{}", fingerprint(&hosted_node_key()))
    }

    /// The body of a run of the tool on HOSTED.
    fn remote_run(&self, response: ryeos_app::execution_policy::ExecutionResponse) -> Value {
        let mut policy = ryeos_app::execution_policy::ExecutionPolicy::projectless(response);
        policy.target = ryeos_app::execution_policy::ExecutionTarget::Site {
            site_id: self.hosted_fixture.site_id(),
        };
        json!({
            "item_ref": TOOL,
            "ref_bindings": {},
            "parameters": {},
            "execution_policy": policy,
        })
    }

    /// POST `body` to ORIGIN's `path`, signed by `key`.
    async fn origin_post(
        &self,
        key: &SigningKey,
        path: &str,
        body: &Value,
    ) -> Result<reqwest::Response> {
        let bytes = serde_json::to_vec(body)?;
        let mut request = self
            .http
            .post(format!("http://{}{path}", self.origin.bind))
            .header("content-type", "application/json")
            .body(bytes.clone());
        for (name, value) in common::build_signed_headers_for_bytes(
            key,
            &self.origin_fixture.node,
            "POST",
            path,
            &bytes,
        ) {
            request = request.header(name, value);
        }
        Ok(request.send().await?)
    }

    /// Run the tool on HOSTED through ORIGIN's `/execute/stream` as U1, and
    /// read the stream descriptor that comes first.
    async fn launch(&self) -> Result<(Sse, Value)> {
        let u1 = common::fast_fixture::user_signing_key();
        let response = self
            .origin_post(
                &u1,
                "/execute/stream",
                &self.remote_run(ryeos_app::execution_policy::ExecutionResponse::Wait),
            )
            .await?;
        ensure!(
            response.status().is_success(),
            "execute stream: {} {}",
            response.status(),
            response.text().await.unwrap_or_default()
        );
        let mut stream = Sse::new(response);
        let first = stream.next().await?.context("no descriptor frame")?;
        ensure!(
            first.event == DESCRIPTOR_EVENT,
            "the first frame is not the descriptor: {first:?}"
        );
        let descriptor = first.data;
        ensure!(descriptor["target_site_id"] == self.hosted_fixture.site_id());
        ensure!(descriptor["audience"] == self.hosted_audience());
        ensure!(descriptor["follow"] == "thread");
        ensure!(descriptor["relay_path"] == RELAY_PATH);
        let thread = descriptor["thread_id"].as_str().context("thread id")?;
        ensure!(
            descriptor["path"] == format!("/threads/{thread}/events/stream"),
            "descriptor path: {descriptor}"
        );
        Ok((stream, descriptor))
    }

    /// POST one relay open to ORIGIN, signed outside by `outer` and carrying
    /// the stream request `signed` for `path`.
    async fn relay_open(
        &self,
        outer: &SigningKey,
        descriptor: &Value,
        path: &str,
        after: Option<i64>,
        signed: &SignedOpen,
    ) -> Result<reqwest::Response> {
        self.origin_post(
            outer,
            RELAY_PATH,
            &json!({
                "job_id": descriptor["job_id"],
                "target_site_id": descriptor["target_site_id"],
                "audience": descriptor["audience"],
                "path": path,
                "after": after,
                "signed": signed.json(),
            }),
        )
        .await
    }

    /// Open the relay for U1's own descriptor and read it.
    async fn relay(&self, descriptor: &Value, after: Option<i64>) -> Result<Sse> {
        let u1 = common::fast_fixture::user_signing_key();
        let path = descriptor["path"].as_str().context("path")?;
        let signed = SignedOpen::sign(&u1, path, &self.hosted_audience());
        let response = self
            .relay_open(&u1, descriptor, path, after, &signed)
            .await?;
        ensure!(
            response.status().is_success(),
            "relay open: {} {}",
            response.status(),
            response.text().await.unwrap_or_default()
        );
        Ok(Sse::new(response))
    }

    /// A GET on HOSTED as `primary`, co-signed by ORIGIN's node key the way a
    /// forwarding node co-signs.
    async fn hosted_get(&self, signed: &SignedOpen, path: &str) -> Result<reqwest::Response> {
        let origin_node = common::fast_fixture::node_signing_key();
        let forwarding_key_id = format!("fp:{}", fingerprint(&origin_node));
        let site = self.origin_fixture.site_id();
        let forwarded = format!(
            "ryeos-forwarded-request-v1\nGET\n{path}\n{}\n{}\n{}\n{}\n{}\n{}\n{forwarding_key_id}\n{site}",
            lillux::cas::sha256_hex(b""),
            signed.timestamp,
            signed.nonce,
            self.hosted_audience(),
            signed.key_id,
            signed.signature,
        );
        let forwarding_signature =
            sign_b64(&origin_node, &lillux::cas::sha256_hex(forwarded.as_bytes()));
        Ok(self
            .http
            .get(format!("http://{}{path}", self.hosted.bind))
            .header("accept", "text/event-stream")
            .header("x-ryeos-key-id", &signed.key_id)
            .header("x-ryeos-timestamp", &signed.timestamp)
            .header("x-ryeos-nonce", &signed.nonce)
            .header("x-ryeos-signature", &signed.signature)
            .header("x-ryeos-forwarding-key-id", forwarding_key_id)
            .header("x-ryeos-forwarding-site-id", site)
            .header("x-ryeos-forwarding-signature", forwarding_signature)
            .send()
            .await?)
    }

    /// The sequences of the thread's durable events as HOSTED serves them to
    /// U1 on its own stream.
    async fn hosted_sequences(&self, thread: &str) -> Result<Vec<i64>> {
        let u1 = common::fast_fixture::user_signing_key();
        let path = format!("/threads/{thread}/events/stream");
        let signed = SignedOpen::sign(&u1, &path, &self.hosted_audience());
        let response = self.hosted_get(&signed, &path).await?;
        ensure!(
            response.status().is_success(),
            "hosted stream: {}",
            response.status()
        );
        let frames = Sse::new(response)
            .until(|frame| is_terminal(&frame.event))
            .await?;
        Ok(frames.iter().filter_map(|frame| frame.id).collect())
    }

    /// How many runs of the tool HOSTED holds for U1.
    async fn hosted_tool_launches(&self) -> Result<usize> {
        let u1 = common::fast_fixture::user_signing_key();
        let path = "/threads";
        let signed = SignedOpen::sign(&u1, path, &self.hosted_audience());
        let response = self.hosted_get(&signed, path).await?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        ensure!(status.is_success(), "hosted thread list: {status} {body}");
        let threads = body
            .pointer("/threads")
            .or_else(|| body.pointer("/result/threads"))
            .or(Some(&body))
            .and_then(Value::as_array)
            .with_context(|| format!("thread list: {body}"))?;
        Ok(threads
            .iter()
            .filter(|thread| thread["item_ref"] == TOOL)
            .count())
    }

    /// Read the run's stream up to the result descriptor ORIGIN sends after
    /// the relayed terminal event.
    async fn result_descriptor(&self, run: &mut Sse, thread: &str) -> Result<Value> {
        let frames = run
            .until(|frame| {
                matches!(
                    frame.event.as_str(),
                    RESULT_DESCRIPTOR_EVENT | SUMMARY_EVENT | "stream_error"
                )
            })
            .await?;
        let last = frames.last().context("no last frame")?;
        ensure!(
            last.event == RESULT_DESCRIPTOR_EVENT,
            "expected the result descriptor, got {last:?}"
        );
        let descriptor = last.data.clone();
        ensure!(descriptor["thread_id"] == thread, "{descriptor}");
        ensure!(
            descriptor["audience"] == self.hosted_audience(),
            "{descriptor}"
        );
        let launch = descriptor["launch_id"].as_str().context("launch id")?;
        ensure!(
            descriptor["path"] == format!("/launches/{launch}/result"),
            "{descriptor}"
        );
        Ok(descriptor)
    }

    /// Sign the result read as U1 and hand it to ORIGIN's relay.
    async fn read_result(&self, descriptor: &Value) -> Result<Frame> {
        let u1 = common::fast_fixture::user_signing_key();
        let path = descriptor["path"].as_str().context("result path")?;
        let signed = SignedOpen::sign(&u1, path, &self.hosted_audience());
        let response = self
            .relay_open(&u1, descriptor, path, None, &signed)
            .await?;
        ensure!(
            response.status().is_success(),
            "result read: {} {}",
            response.status(),
            response.text().await.unwrap_or_default()
        );
        Sse::new(response)
            .next()
            .await?
            .context("no result read frame")
    }

    /// Finish the run as a client does: the result read, then the summary,
    /// which is the destination's signed launch result.
    async fn finish(&self, run: &mut Sse, thread: &str) -> Result<Value> {
        let descriptor = self.result_descriptor(run, thread).await?;
        let fetched = self.read_result(&descriptor).await?;
        ensure!(
            fetched.event == RESULT_FETCHED_EVENT,
            "result read: {fetched:?}"
        );
        let frames = run
            .until(|frame| frame.event == SUMMARY_EVENT || frame.event == "stream_error")
            .await?;
        let last = frames.last().context("no last frame")?;
        ensure!(last.event == SUMMARY_EVENT, "the run ended with {last:?}");
        let summary = &last.data;
        ensure!(
            summary["thread"]["thread_id"] == thread,
            "summary: {summary}"
        );
        ensure!(
            summary["thread"]["status"] == "completed",
            "summary: {summary}"
        );
        ensure!(
            summary["launch_id"] == descriptor["launch_id"],
            "summary: {summary}"
        );
        ensure!(
            summary["result_attestation"]["schema"] == LAUNCH_RESULT_SCHEMA,
            "summary: {summary}"
        );
        Ok(summary.clone())
    }

    /// ORIGIN's sync job `job_id`, as its operator U1 inspects it.
    async fn origin_job(&self, job_id: &str) -> Result<Value> {
        let response = self
            .origin_post(
                &common::fast_fixture::user_signing_key(),
                "/execute",
                &json!({
                    "item_ref": "service:sync/jobs/inspect",
                    "ref_bindings": {},
                    "parameters": {"job_id": job_id},
                    "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
                        ryeos_app::execution_policy::ExecutionResponse::Wait,
                    ),
                }),
            )
            .await?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        ensure!(status.is_success(), "sync job inspect: {status} {body}");
        body.pointer("/result/job")
            .cloned()
            .with_context(|| format!("sync job inspect: {body}"))
    }
}

/// Every relayed frame carries HOSTED's site and the destination frame whole;
/// returns the relayed sequences.
fn relayed_sequences(pair: &Pair, frames: &[Frame], thread: &str) -> Result<Vec<i64>> {
    let mut sequences = Vec::new();
    for frame in frames {
        ensure!(
            frame.data["site_id"] == pair.hosted_fixture.site_id(),
            "a relayed frame without HOSTED's site: {frame:?}"
        );
        let inner = frame.data.get("frame").context("relayed frame body")?;
        ensure!(
            frame.data.as_object().map(serde_json::Map::len) == Some(2),
            "the relay adds only the site: {frame:?}"
        );
        if let Some(owner) = inner.get("thread_id").and_then(Value::as_str) {
            ensure!(owner == thread, "a frame of another thread: {frame:?}");
        }
        if let Some(sequence) = frame.id {
            sequences.push(sequence);
        }
    }
    Ok(sequences)
}

fn assert_exactly_once(relayed: &[i64], hosted: &[i64]) -> Result<()> {
    ensure!(
        relayed.windows(2).all(|pair| pair[0] < pair[1]),
        "relayed sequences out of order or duplicated: {relayed:?}"
    );
    ensure!(
        relayed == hosted,
        "relayed sequences {relayed:?} differ from HOSTED's {hosted:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_remote_stream_relays_the_target_threads_events_in_order_and_ends_with_the_pull_summary()
-> Result<()> {
    let pair = start_pair().await?;
    let (mut run, descriptor) = pair.launch().await?;
    let thread = descriptor["thread_id"].as_str().unwrap().to_owned();

    let frames = pair
        .relay(&descriptor, None)
        .await?
        .until(|frame| is_terminal(&frame.event))
        .await?;
    ensure!(frames.last().unwrap().event == "thread_completed");
    let relayed = relayed_sequences(&pair, &frames, &thread)?;
    assert_exactly_once(&relayed, &pair.hosted_sequences(&thread).await?)?;

    pair.finish(&mut run, &thread).await?;
    ensure!(
        pair.hosted_tool_launches().await? == 1,
        "HOSTED holds one launch"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_target_stream_resumes_without_re_executing() -> Result<()> {
    let pair = start_pair().await?;
    let (mut run, descriptor) = pair.launch().await?;
    let thread = descriptor["thread_id"].as_str().unwrap().to_owned();

    // Read the first durable frame, then drop the relay.
    let mut first = pair.relay(&descriptor, None).await?;
    let before = first.until(|frame| frame.id.is_some()).await?;
    drop(first);
    let mut relayed = relayed_sequences(&pair, &before, &thread)?;
    let last = *relayed.last().context("no durable frame before the drop")?;

    // A fresh signed open resumes after the last delivered sequence.
    let after = pair
        .relay(&descriptor, Some(last))
        .await?
        .until(|frame| is_terminal(&frame.event))
        .await?;
    relayed.extend(relayed_sequences(&pair, &after, &thread)?);
    assert_exactly_once(&relayed, &pair.hosted_sequences(&thread).await?)?;

    pair.finish(&mut run, &thread).await?;
    ensure!(
        pair.hosted_tool_launches().await? == 1,
        "the resume never re-executed"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_target_that_stops_mid_stream_ends_the_callers_stream_typed_and_leaves_the_job_recoverable()
-> Result<()> {
    let mut pair = start_pair().await?;
    let (mut run, descriptor) = pair.launch().await?;
    let job_id = descriptor["job_id"].as_str().unwrap().to_owned();

    pair.hosted.kill_daemon().await?;

    // The caller's open finds no destination.
    let mut relay = pair.relay(&descriptor, None).await?;
    let refused = relay.next().await?.context("relay frame")?;
    ensure!(
        refused.event == "stream_error"
            && refused.data["code"] == "remote_stream_target_unreachable",
        "relay: {refused:?}"
    );

    // The caller's run ends typed, naming the job.
    let frames = run.until(|frame| frame.event == "stream_error").await?;
    let lost = frames.last().unwrap();
    ensure!(lost.data["code"] == "remote_stream_lost", "run: {lost:?}");
    ensure!(lost.data["job_id"] == job_id, "run: {lost:?}");

    // The job is left for sync-job recovery.
    let job = pair.origin_job(&job_id).await?;
    ensure!(job["state"] == "retryable", "job: {job}");
    ensure!(job["phase"] == "remote_stream_lost", "job: {job}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_for_another_principals_thread_is_refused_at_the_target() -> Result<()> {
    let pair = start_pair().await?;
    let (mut run, descriptor) = pair.launch().await?;
    let thread = descriptor["thread_id"].as_str().unwrap().to_owned();
    let path = format!("/threads/{thread}/events/stream");

    // U2 signs for U1's thread directly at HOSTED, co-signed as a forwarding
    // node could: HOSTED's ownership check answers as for a missing thread.
    let u2 = u2_key();
    let signed = SignedOpen::sign(&u2, &path, &pair.hosted_audience());
    let response = pair.hosted_get(&signed, &path).await?;
    ensure!(
        response.status() == reqwest::StatusCode::NOT_FOUND,
        "another principal's open: {}",
        response.status()
    );

    // Through ORIGIN, U2 holds no binding for U1's job.
    let signed = SignedOpen::sign(&u2, &path, &pair.hosted_audience());
    let response = pair
        .relay_open(&u2, &descriptor, &path, None, &signed)
        .await?;
    let status = response.status();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    ensure!(
        status == reqwest::StatusCode::NOT_FOUND && body["code"] == "remote_stream_binding_unknown",
        "relay for another principal: {status} {body}"
    );

    pair.relay(&descriptor, None)
        .await?
        .until(|frame| is_terminal(&frame.event))
        .await?;
    pair.finish(&mut run, &thread).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_stream_open_is_refused() -> Result<()> {
    let pair = start_pair().await?;
    let (mut run, descriptor) = pair.launch().await?;
    let thread = descriptor["thread_id"].as_str().unwrap().to_owned();
    let path = descriptor["path"].as_str().unwrap().to_owned();
    let u1 = common::fast_fixture::user_signing_key();
    let signed = SignedOpen::sign(&u1, &path, &pair.hosted_audience());

    let response = pair
        .relay_open(&u1, &descriptor, &path, None, &signed)
        .await?;
    ensure!(response.status().is_success(), "first open");
    Sse::new(response)
        .until(|frame| is_terminal(&frame.event))
        .await?;

    // The same signed open again, under a fresh outer signature: ORIGIN does
    // not co-sign it twice.
    let response = pair
        .relay_open(&u1, &descriptor, &path, None, &signed)
        .await?;
    let status = response.status();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    ensure!(
        status == reqwest::StatusCode::CONFLICT && body["code"] == "remote_stream_open_replayed",
        "replayed relay open: {status} {body}"
    );

    // Replayed straight at HOSTED, its own nonce record refuses it.
    let response = pair.hosted_get(&signed, &path).await?;
    ensure!(
        response.status() == reqwest::StatusCode::UNAUTHORIZED,
        "replayed open at HOSTED: {}",
        response.status()
    );

    pair.finish(&mut run, &thread).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_open_for_another_thread_is_refused() -> Result<()> {
    let pair = start_pair().await?;
    let (mut run, descriptor) = pair.launch().await?;
    let thread = descriptor["thread_id"].as_str().unwrap().to_owned();
    let u1 = common::fast_fixture::user_signing_key();

    let other = "/threads/T-0123456789abcdef0123456789abcdef/events/stream";
    let signed = SignedOpen::sign(&u1, other, &pair.hosted_audience());
    let response = pair
        .relay_open(&u1, &descriptor, other, None, &signed)
        .await?;
    let status = response.status();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    ensure!(
        status == reqwest::StatusCode::FORBIDDEN && body["code"] == "remote_stream_path_refused",
        "open for another thread: {status} {body}"
    );

    let mut unknown = descriptor.clone();
    unknown["job_id"] = json!("remote-execute:00000000-0000-0000-0000-000000000000");
    let path = descriptor["path"].as_str().unwrap();
    let signed = SignedOpen::sign(&u1, path, &pair.hosted_audience());
    let response = pair.relay_open(&u1, &unknown, path, None, &signed).await?;
    let status = response.status();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    ensure!(
        status == reqwest::StatusCode::NOT_FOUND && body["code"] == "remote_stream_binding_unknown",
        "open for another job: {status} {body}"
    );

    pair.relay(&descriptor, None)
        .await?
        .until(|frame| is_terminal(&frame.event))
        .await?;
    pair.finish(&mut run, &thread).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_child_owned_by_someone_else_is_absent_from_the_relayed_stream() -> Result<()> {
    let pair = start_pair().await?;
    // HOSTED's operator runs the same item on HOSTED: a thread on the same
    // node that U1 does not own.
    let (status, body) = pair.hosted.post_execute(TOOL, ".", json!({})).await?;
    ensure!(status.is_success(), "HOSTED's own run: {status} {body}");
    let foreign = body["thread"]["thread_id"]
        .as_str()
        .context("HOSTED's own run thread")?
        .to_owned();

    let (mut run, descriptor) = pair.launch().await?;
    let thread = descriptor["thread_id"].as_str().unwrap().to_owned();
    ensure!(thread != foreign);
    let frames = pair
        .relay(&descriptor, None)
        .await?
        .until(|frame| is_terminal(&frame.event))
        .await?;
    // Every relayed frame is U1's thread's; nothing of the other thread.
    relayed_sequences(&pair, &frames, &thread)?;
    ensure!(
        !frames
            .iter()
            .any(|frame| frame.data.to_string().contains(&foreign)),
        "a frame of a thread U1 does not own was relayed"
    );
    pair.finish(&mut run, &thread).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_non_wait_launch_mode_to_a_remote_site_is_refused_typed() -> Result<()> {
    let pair = start_pair().await?;
    let u1 = common::fast_fixture::user_signing_key();
    let response = pair
        .origin_post(
            &u1,
            "/execute/stream",
            &pair.remote_run(ryeos_app::execution_policy::ExecutionResponse::Accepted),
        )
        .await?;
    let status = response.status();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    ensure!(
        status == reqwest::StatusCode::BAD_REQUEST
            && body["code"] == "remote_stream_launch_mode_unsupported"
            && body["launch_mode"] == "accepted",
        "accepted to a remote site: {status} {body}"
    );
    ensure!(
        pair.hosted_tool_launches().await? == 0,
        "nothing launched on HOSTED"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_that_disconnects_leaves_the_job_to_recovery_and_ends_the_relay() -> Result<()> {
    let pair = start_pair().await?;
    let (run, descriptor) = pair.launch().await?;
    let job_id = descriptor["job_id"].as_str().unwrap().to_owned();
    drop(run);

    // ORIGIN keeps no authority to read on: the job's binding ends with the
    // caller's stream. The probe names another audience, so while the binding
    // lives it is refused without opening anything, and once the binding is
    // gone it is refused as unknown.
    let u1 = common::fast_fixture::user_signing_key();
    let path = descriptor["path"].as_str().unwrap();
    let mut probe = descriptor.clone();
    probe["audience"] = json!("fp:not-the-destination");
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let signed = SignedOpen::sign(&u1, path, "fp:not-the-destination");
        let response = pair.relay_open(&u1, &probe, path, None, &signed).await?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if status == reqwest::StatusCode::NOT_FOUND {
            ensure!(
                body["code"] == "remote_stream_binding_unknown",
                "relay after disconnect: {body}"
            );
            break;
        }
        ensure!(
            status == reqwest::StatusCode::FORBIDDEN
                && body["code"] == "remote_stream_target_mismatch",
            "probe while the binding lives: {status} {body}"
        );
        ensure!(
            std::time::Instant::now() < deadline,
            "the binding outlived the caller's stream"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    // The job is left exactly as an interrupted forward: running, with its
    // attempt open, for sync-job recovery to settle.
    let job = pair.origin_job(&job_id).await?;
    ensure!(job["state"] == "running", "job: {job}");
    ensure!(job["phase"] == "remote_streaming", "job: {job}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_streamed_run_pulls_only_after_the_attested_result_verifies() -> Result<()> {
    let pair = start_pair().await?;

    // A result read the destination refuses: its signed request was already
    // spent straight at HOSTED, so HOSTED refuses the relayed replay and
    // ORIGIN settles nothing from any other read.
    let (mut refused_run, descriptor) = pair.launch().await?;
    let refused_thread = descriptor["thread_id"].as_str().unwrap().to_owned();
    let refused_job = descriptor["job_id"].as_str().unwrap().to_owned();
    pair.relay(&descriptor, None)
        .await?
        .until(|frame| is_terminal(&frame.event))
        .await?;
    let result = pair
        .result_descriptor(&mut refused_run, &refused_thread)
        .await?;
    let path = result["path"].as_str().unwrap().to_owned();
    let u1 = common::fast_fixture::user_signing_key();
    let signed = SignedOpen::sign(&u1, &path, &pair.hosted_audience());
    let spent = pair.hosted_get(&signed, &path).await?;
    ensure!(
        spent.status().is_success(),
        "direct read: {}",
        spent.status()
    );
    let response = pair.relay_open(&u1, &result, &path, None, &signed).await?;
    ensure!(response.status().is_success(), "relay of a spent read");
    let refusal = Sse::new(response).next().await?.context("relay frame")?;
    ensure!(
        refusal.event == "stream_error" && refusal.data["code"] == "remote_stream_open_refused",
        "relay of a spent read: {refusal:?}"
    );
    let frames = refused_run
        .until(|frame| frame.event == "stream_error" || frame.event == SUMMARY_EVENT)
        .await?;
    let ended = frames.last().unwrap();
    ensure!(
        ended.event == "stream_error" && ended.data["code"] == "remote_stream_result_unattested",
        "run without a verified result: {ended:?}"
    );
    ensure!(ended.data["job_id"] == refused_job, "{ended:?}");
    let job = pair.origin_job(&refused_job).await?;
    ensure!(job["state"] == "failed", "job: {job}");
    ensure!(
        job["phase"] == "remote_stream_result_unattested",
        "job: {job}"
    );

    // A verified result: the job is still streaming after the terminal
    // event, and settles only once the signed read verified.
    let (mut run, descriptor) = pair.launch().await?;
    let thread = descriptor["thread_id"].as_str().unwrap().to_owned();
    let job_id = descriptor["job_id"].as_str().unwrap().to_owned();
    pair.relay(&descriptor, None)
        .await?
        .until(|frame| is_terminal(&frame.event))
        .await?;
    let job = pair.origin_job(&job_id).await?;
    ensure!(
        job["state"] == "running" && job["phase"] == "remote_streaming",
        "job before the signed read: {job}"
    );
    pair.finish(&mut run, &thread).await?;
    let job = pair.origin_job(&job_id).await?;
    ensure!(
        job["state"] == "completed",
        "job after the signed read: {job}"
    );
    Ok(())
}

/// The mock-provider config, pointing at `base_url`.
fn plant_provider(root: &Path, base_url: &str, signer: &SigningKey) -> Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime/model-providers");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"family: chat_completions
transport:
  kind: remote_http
  base_url: "{base_url}"
body_template:
  model: "{{model}}"
  messages: "{{messages}}"
  tools: "{{tools}}"
  stream: "{{stream}}"
auth: {{}}
headers: {{}}
schemas:
  streaming:
    mode: delta_merge
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
pricing:
  input_per_million: "0.0"
  output_per_million: "0.0"
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("mock.yaml"), signed)?;
    Ok(())
}

/// A project whose directive asks the mock provider, with routing to it.
fn plant_waiting_project(project: &Path, signer: &SigningKey) -> Result<()> {
    let config = project.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&config)?;
    let routing = "tiers:\n  general:\n    provider: mock\n    model: mock-model\n    context_window: 200000\n";
    std::fs::write(
        config.join("model_routing.yaml"),
        lillux::signature::sign_content(routing, signer, "#", None),
    )?;
    let directives = project.join(".ryeos/directives/test");
    std::fs::create_dir_all(&directives)?;
    let directive = "---\nname: waits\ncategory: \"test\"\ndescription: \"Waits on a provider that never answers\"\nmodel:\n  tier: general\n---\nSay hello.\n";
    std::fs::write(
        directives.join("waits.md"),
        lillux::signature::sign_content(directive, signer, "<!--", Some("-->")),
    )?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_launch_result_read_refuses_another_principal_and_a_running_launch() -> Result<()> {
    // A provider that accepts connections and never answers keeps the
    // launch running for as long as the test needs it.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let silent = format!("http://{}", listener.local_addr()?);
    let _silent = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    let u2 = u2_key();
    let (node, fixture) = DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            common::fast_fixture::register_workflow_bundles(state_path, fixture)?;
            common::fast_fixture::register_config_fixture_bundle(
                state_path,
                "fixture-remote-stream-silent-provider",
                fixture,
                |root| plant_provider(root, &silent, &fixture.publisher),
            )?;
            authorize_local_client(state_path, fixture, &u2, &[])
        },
        |_| {},
    )
    .await?;
    let project = tempfile::tempdir()?;
    plant_waiting_project(project.path(), &fixture.publisher)?;

    let launch = "L-0123456789abcdef0123456789abcdef";
    let (status, body) = node
        .post_json(
            "/execute/launch",
            json!({
                "item_ref": "directive:test/waits",
                "launch_id": launch,
                "ref_bindings": {"model": "directive:test/waits"},
                "project_path": project.path().to_str().unwrap(),
                "parameters": {},
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_live(
                    ryeos_app::execution_policy::ExecutionResponse::Accepted,
                ),
            }),
        )
        .await?;
    ensure!(
        status == reqwest::StatusCode::ACCEPTED,
        "launch: {status} {body}"
    );

    let http = reqwest::Client::new();
    let read = |key: SigningKey, launch: &'static str| {
        let http = http.clone();
        let bind = node.bind;
        let node_key = fixture.node.clone();
        async move {
            let path = format!("/launches/{launch}/result");
            let mut request = http.get(format!("http://{bind}{path}"));
            for (name, value) in
                common::build_signed_headers_for_bytes(&key, &node_key, "GET", &path, &[])
            {
                request = request.header(name, value);
            }
            let response = request.send().await?;
            let status = response.status();
            let body: Value = response.json().await.unwrap_or(Value::Null);
            anyhow::Ok((status, body))
        }
    };

    // The owner's launch has not settled.
    let (status, body) = read(fixture.user.clone(), launch).await?;
    ensure!(
        status == reqwest::StatusCode::CONFLICT && body["code"] == "launch_not_terminal",
        "running launch: {status} {body}"
    );

    // Another principal is answered exactly as for a launch that does not
    // exist.
    let foreign = read(u2.clone(), launch).await?;
    let missing = read(u2, "L-ffffffffffffffffffffffffffffffff").await?;
    ensure!(
        foreign.0 == reqwest::StatusCode::NOT_FOUND,
        "foreign: {foreign:?}"
    );
    ensure!(
        foreign == missing,
        "foreign {foreign:?} != missing {missing:?}"
    );
    drop(project);
    Ok(())
}
