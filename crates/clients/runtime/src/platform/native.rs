//! The native platform: signed HTTP over the shared client transport, tokio
//! timers and local tasks, and owner-private files for the small durable
//! store.
//!
//! Requests are signed over the exact body bytes the runtime encoded, so a
//! retry is byte-identical. Paths under `/ui/` also carry the session
//! credential as a `ryeos_session=<id>` cookie header (there is no cookie jar:
//! the credential is held here and nowhere else). Tasks run on the calling
//! thread's [`tokio::task::LocalSet`]; spawning outside one panics.

use std::cell::RefCell;
use std::future::Future;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::RngCore;
use ryeos_client_transport::TransportError;
use ryeos_client_transport::bounded::{BoundedReadError, read_body_bounded, read_error_excerpt};
use ryeos_client_transport::discovery::discover_audience;
use ryeos_client_transport::http::{resolve_daemon_url, signed_client};
use ryeos_client_transport::signing::{SignHeaders, Signer};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::admission::decode_session;
use crate::api::{LAUNCH_MINT_PATH, SESSION_CURRENT_PATH};
use crate::codec::{decode_strict, encode_exact};
use crate::error::RuntimeError;
use crate::platform::{
    Auth, ByteSource, Clock, Elapsed, EstablishMode, EstablishedSession, MAX_TEXT_RESPONSE_BYTES,
    Platform, ReplacementMode, Spawner, Store, TaskHandle, Transport,
};

/// The most a single activation of a launch URL is retried for. Activation is
/// replayable, so a lost response is recovered by asking again.
const ACTIVATION_DEADLINE: Duration = Duration::from_secs(55);
const ACTIVATION_ATTEMPT: Duration = Duration::from_secs(5);
const ACTIVATION_RETRY_PAUSE: Duration = Duration::from_millis(250);

/// Why the platform could not be built.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("no system directory found")]
    NoSystemDir,

    #[error("transport: {0}")]
    Transport(#[from] TransportError),
}

/// What a fresh session is minted for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintRequest {
    /// The authored shared presentation Config.
    pub config_ref: String,
    /// Explicit project context; absent means node level.
    pub project_path: Option<String>,
}

fn app_root() -> Option<PathBuf> {
    std::env::var_os("RYEOS_APP_ROOT")
        .map(PathBuf::from)
        .or_else(|| dirs::data_dir().map(|dir| dir.join("ryeos")))
}

/// Where `ryeos init` writes the operator-signed genesis record beneath an app
/// root, its schema, and the most of it read. The daemon reads the same file
/// (its operator public identity); this read only chooses which mint body to
/// send, and the daemon's mint and every dispatch judge the operator again.
const OPERATOR_GENESIS: &str = ".ryeos/node/operator/genesis.json";
const OPERATOR_GENESIS_SCHEMA: &str = "ryeos/operator-genesis/v1";
const MAX_OPERATOR_GENESIS_BYTES: u64 = 64 * 1024;

/// The configured local operator's principal (`fp:<fingerprint>`) beneath
/// `app_root`, or nothing when the record is absent, unreadable, too large,
/// of another schema or without a fingerprint.
fn configured_operator_principal(app_root: &std::path::Path) -> Option<String> {
    let bytes = lillux::read_regular_file_bounded_no_follow(
        &app_root.join(OPERATOR_GENESIS),
        MAX_OPERATOR_GENESIS_BYTES,
    )
    .ok()?;
    let document: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    if document.get("schema").and_then(serde_json::Value::as_str) != Some(OPERATOR_GENESIS_SCHEMA) {
        return None;
    }
    let fingerprint = document.get("operator_fingerprint")?.as_str()?;
    Some(format!("fp:{fingerprint}"))
}

/// Whether the signer with `fingerprint` is the configured local operator of
/// the node beneath `app_root`, compared as principals in the daemon's form.
fn is_configured_local_operator(app_root: &std::path::Path, fingerprint: &str) -> bool {
    configured_operator_principal(app_root)
        .is_some_and(|operator| operator == format!("fp:{fingerprint}"))
}

/// The hosted principal a mint names: none on the local lane, else the
/// signer's own principal (none without a signer).
fn mint_user_principal(local_lane: bool, signer_fingerprint: Option<&str>) -> Option<String> {
    if local_lane {
        None
    } else {
        signer_fingerprint.map(|fingerprint| format!("fp:{fingerprint}"))
    }
}

fn network(path: &str, what: &str, error: impl std::fmt::Display) -> RuntimeError {
    RuntimeError::Network {
        path: path.to_owned(),
        message: format!("{what}: {error}"),
    }
}

/// The body of `response` as text, refused before any of it is decoded when it
/// is longer than `limit` bytes. A declared Content-Length over the limit is
/// refused without reading the body.
async fn bounded_text(
    path: &str,
    response: reqwest::Response,
    limit: usize,
) -> Result<String, RuntimeError> {
    let bytes = bounded_bytes(path, response, limit).await?;
    String::from_utf8(bytes).map_err(|_| RuntimeError::UnreadableResponse {
        path: path.to_owned(),
    })
}

async fn bounded_bytes(
    path: &str,
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, RuntimeError> {
    read_body_bounded(&mut response, limit)
        .await
        .map_err(|error| match error {
            BoundedReadError::TooLarge(_) => {
                RuntimeError::response_too_large(path, u64::try_from(limit).unwrap_or(u64::MAX))
            }
            BoundedReadError::Read(_) => RuntimeError::UnreadableResponse {
                path: path.to_owned(),
            },
        })
}

fn bounded_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn seat_history_stream_response(
    status: reqwest::StatusCode,
    content_type: Option<&reqwest::header::HeaderValue>,
    content_length: Option<u64>,
) -> bool {
    status == reqwest::StatusCode::OK
        && content_length != Some(0)
        && content_type
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("text/event-stream"))
}

/// The session credential a launch response set, if it named one.
fn cookie_session(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .filter_map(|pair| pair.trim().strip_prefix("ryeos_session="))
        .map(str::to_owned)
        .find(|value| bounded_token(value))
}

// ---------------------------------------------------------------------------
// The signed connection
// ---------------------------------------------------------------------------

/// One pooled connection and the identity that signs it. Shared by the
/// transport and the authentication seam.
struct Link {
    base_url: String,
    audience: String,
    signer: Option<Signer>,
    http: reqwest::Client,
    /// The session credential, once established.
    session: RefCell<Option<String>>,
}

impl Link {
    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url.trim_end_matches('/'), path)
    }

    fn sign(&self, method: &str, path: &str, body: &[u8]) -> Result<SignHeaders, RuntimeError> {
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| RuntimeError::Sign("no identity found - run ryeos init".to_owned()))?;
        signer
            .sign(method, path, body, &self.audience)
            .map_err(|error| RuntimeError::Sign(error.to_string()))
    }

    fn cookie(&self, path: &str) -> Option<String> {
        path.starts_with("/ui/")
            .then(|| self.session.borrow().clone())
            .flatten()
            .map(|session_id| format!("ryeos_session={session_id}"))
    }

    fn signed(
        &self,
        builder: reqwest::RequestBuilder,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<reqwest::RequestBuilder, RuntimeError> {
        let headers = self.sign(method, path, body)?;
        let mut builder = builder
            .header("x-ryeos-key-id", &headers.key_id)
            .header("x-ryeos-timestamp", &headers.timestamp)
            .header("x-ryeos-nonce", &headers.nonce)
            .header("x-ryeos-signature", &headers.signature);
        if let Some(cookie) = self.cookie(path) {
            builder = builder.header("cookie", cookie);
        }
        Ok(builder)
    }

    fn get_request(
        &self,
        path: &str,
        accept: Option<&str>,
    ) -> Result<reqwest::RequestBuilder, RuntimeError> {
        let mut builder = self.http.get(self.url(path));
        if let Some(accept) = accept {
            builder = builder.header("accept", accept);
        }
        self.signed(builder, "GET", path, b"")
    }

    fn post_request(
        &self,
        path: &str,
        body: String,
        accept: &str,
    ) -> Result<reqwest::RequestBuilder, RuntimeError> {
        let bytes = body.into_bytes();
        let builder = self
            .http
            .post(self.url(path))
            .header("content-type", "application/json")
            .header("accept", accept);
        Ok(self.signed(builder, "POST", path, &bytes)?.body(bytes))
    }

    async fn send(
        &self,
        path: &str,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, RuntimeError> {
        request
            .send()
            .await
            .map_err(|error| network(path, "request send", error))
    }

    /// The daemon's own message for a non-2xx answer.
    async fn refusal(path: &str, mut response: reqwest::Response) -> RuntimeError {
        let status = response.status().as_u16();
        // Only an excerpt of an error body is ever shown, so only that is read.
        let message =
            super::daemon_error_message(read_error_excerpt(&mut response).await.as_bytes());
        RuntimeError::Daemon {
            path: path.to_owned(),
            status,
            message,
        }
    }

    /// The body of a 2xx answer as text.
    async fn text(path: &str, response: reqwest::Response) -> Result<String, RuntimeError> {
        if !response.status().is_success() {
            return Err(Self::refusal(path, response).await);
        }
        bounded_text(path, response, MAX_TEXT_RESPONSE_BYTES).await
    }

    fn adopt(&self, session_id: &str) -> Result<(), RuntimeError> {
        if !bounded_token(session_id) {
            return Err(RuntimeError::BindingRequest(
                "replacement UI session id is not a bounded transport token".to_owned(),
            ));
        }
        *self.session.borrow_mut() = Some(session_id.to_owned());
        Ok(())
    }

    /// The authenticated session record, unwrapped, and the typed session.
    async fn current(
        &self,
    ) -> Result<(serde_json::Value, ryeos_client_base::ui::BrowserSession), RuntimeError> {
        let request = self.get_request(SESSION_CURRENT_PATH, Some("application/json"))?;
        let response = self.send(SESSION_CURRENT_PATH, request).await?;
        decode_session(&Self::text(SESSION_CURRENT_PATH, response).await?)
    }
}

// ---------------------------------------------------------------------------
// Clock and tasks
// ---------------------------------------------------------------------------

/// Wall clock and timers on tokio time.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeClock;

impl Clock for NativeClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> {
        tokio::time::sleep(duration)
    }

    async fn timeout<F: Future>(
        &self,
        duration: Duration,
        future: F,
    ) -> Result<F::Output, Elapsed> {
        tokio::time::timeout(duration, future)
            .await
            .map_err(|_| Elapsed)
    }
}

/// A task on the local set. Dropping the handle aborts the task.
pub struct NativeTask(tokio::task::JoinHandle<()>);

impl TaskHandle for NativeTask {
    fn abort(&self) {
        self.0.abort();
    }

    fn is_finished(&self) -> bool {
        self.0.is_finished()
    }
}

impl Drop for NativeTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Spawns onto the calling thread's local set.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeSpawner;

impl Spawner for NativeSpawner {
    type Handle = NativeTask;

    fn spawn(&self, future: impl Future<Output = ()> + 'static) -> NativeTask {
        NativeTask(tokio::task::spawn_local(future))
    }
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

/// A response body read chunk by chunk.
pub struct ResponseSource {
    path: String,
    response: reqwest::Response,
}

impl ByteSource for ResponseSource {
    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, RuntimeError> {
        match self.response.chunk().await {
            Ok(chunk) => Ok(chunk.map(|bytes| bytes.to_vec())),
            Err(error) => Err(network(&self.path, "read stream", error)),
        }
    }
}

/// Signed requests to the daemon.
pub struct NativeTransport {
    link: Rc<Link>,
}

impl Transport for NativeTransport {
    type Sse = ResponseSource;
    type Frames = ResponseSource;

    async fn get(&self, path: &str) -> Result<String, RuntimeError> {
        let request = self.link.get_request(path, Some("application/json"))?;
        let response = self.link.send(path, request).await?;
        Link::text(path, response).await
    }

    async fn get_bytes(&self, path: &str, max_bytes: usize) -> Result<Vec<u8>, RuntimeError> {
        let request = self.link.get_request(path, Some("image/*"))?;
        let response = self.link.send(path, request).await?;
        if !response.status().is_success() {
            return Err(Link::refusal(path, response).await);
        }
        bounded_bytes(path, response, max_bytes).await
    }

    async fn post_encoded(&self, path: &str, body: String) -> Result<String, RuntimeError> {
        let request = self.link.post_request(path, body, "application/json")?;
        let response = self.link.send(path, request).await?;
        Link::text(path, response).await
    }

    async fn open_sse(&self, path: &str) -> Result<ResponseSource, RuntimeError> {
        let request = self.link.get_request(path, Some("text/event-stream"))?;
        let response = self.link.send(path, request).await?;
        if !response.status().is_success() {
            return Err(Link::refusal(path, response).await);
        }
        Ok(ResponseSource {
            path: path.to_owned(),
            response,
        })
    }

    async fn open_history(&self, path: &str, body: String) -> Result<ResponseSource, RuntimeError> {
        let request = self.link.post_request(path, body, "text/event-stream")?;
        let response = self.link.send(path, request).await?;
        if !response.status().is_success() {
            return Err(Link::refusal(path, response).await);
        }
        if !seat_history_stream_response(
            response.status(),
            response.headers().get(reqwest::header::CONTENT_TYPE),
            response.content_length(),
        ) {
            return Err(RuntimeError::BindingRequest(
                "seat history did not return a nonempty event stream response".to_owned(),
            ));
        }
        Ok(ResponseSource {
            path: path.to_owned(),
            response,
        })
    }
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

/// Session establishment: mint and redeem, adopt, and in-place replacement.
pub struct NativeAuth {
    link: Rc<Link>,
    mint: Option<MintRequest>,
    /// Mint the local lane (no hosted principal): the link is the daemon this
    /// app root names and the signer is that node's configured local operator.
    /// Decided once at connect; see [`is_configured_local_operator`].
    local_lane: bool,
}

impl NativeAuth {
    async fn mint_fresh(&self) -> Result<EstablishedSession, RuntimeError> {
        if self.link.session.borrow().is_some() {
            let (current, session) = self.link.current().await?;
            return Ok(EstablishedSession {
                session_id: session.session_id,
                current,
            });
        }
        let mint = self.mint.as_ref().ok_or_else(|| {
            RuntimeError::BindingRequest(
                "this platform was built without a presentation to mint".to_owned(),
            )
        })?;
        // The operator's own seat names no hosted principal; every other
        // signer mints the hosted lane. A refused mint is reported, never
        // retried with the other body.
        let user_principal_id = mint_user_principal(
            self.local_lane,
            self.link
                .signer
                .as_ref()
                .map(|signer| signer.fingerprint.as_str()),
        );
        let body = encode_exact(&ryeos_client_base::presentation::launch_mint_body(
            &mint.config_ref,
            mint.project_path.as_deref(),
            user_principal_id.as_deref(),
        ))?;
        let request = self
            .link
            .post_request(LAUNCH_MINT_PATH, body, "application/json")?;
        let response = self.link.send(LAUNCH_MINT_PATH, request).await?;
        let minted = decode_strict(&Link::text(LAUNCH_MINT_PATH, response).await?)?;
        if minted
            .get("ui_binding_contract_revision")
            .and_then(serde_json::Value::as_str)
            != Some(ryeos_client_base::UI_BINDING_CONTRACT_REVISION)
        {
            return Err(RuntimeError::Decode(format!(
                "UI binding contract mismatch: daemon must advertise '{}'",
                ryeos_client_base::UI_BINDING_CONTRACT_REVISION
            )));
        }
        let (Some(session_id), Some(launch_url)) = (
            minted.get("session_id").and_then(serde_json::Value::as_str),
            minted.get("launch_url").and_then(serde_json::Value::as_str),
        ) else {
            return Err(RuntimeError::UnreadableResponse {
                path: LAUNCH_MINT_PATH.to_owned(),
            });
        };
        let launch_path = self.launch_path(launch_url)?;
        self.redeem_path(&launch_path, Some(session_id)).await
    }

    /// The origin-relative launch route of `launch_url`, which may be the
    /// route itself or an absolute URL. An absolute URL names the origin a
    /// browser reaches the node at (its public origin, which can differ from
    /// the address this client connects to); the launch token is redeemed
    /// against the configured daemon origin either way, so only the route is
    /// taken from it.
    fn launch_path(&self, launch_url: &str) -> Result<String, RuntimeError> {
        if launch_url.starts_with("/ui/launch/") {
            return Ok(launch_url.to_owned());
        }
        let origin = self.link.base_url.trim_end_matches('/');
        if let Some(path) = launch_url.strip_prefix(origin) {
            return Ok(path.to_owned());
        }
        let parsed = reqwest::Url::parse(launch_url).map_err(|_| {
            RuntimeError::BindingRequest("minted UI launch URL is not a valid URL".to_owned())
        })?;
        if !matches!(parsed.scheme(), "http" | "https") || !parsed.path().starts_with("/ui/launch/")
        {
            return Err(RuntimeError::BindingRequest(
                "minted UI launch URL is not a launch route".to_owned(),
            ));
        }
        Ok(parsed.path().to_owned())
    }

    /// Activate a daemon-minted immutable session and adopt only the exact
    /// authenticated result. Activation is replayable for response-loss
    /// recovery; a replacement keeps the predecessor credential until the
    /// successor is observed. When `expected` is absent the session is the one
    /// the launch response names.
    async fn redeem_path(
        &self,
        launch_path: &str,
        expected: Option<&str>,
    ) -> Result<EstablishedSession, RuntimeError> {
        let valid_launch_path = launch_path
            .strip_prefix("/ui/launch/")
            .is_some_and(|token| {
                !token.is_empty()
                    && token.len() <= 128
                    && token
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            });
        if !valid_launch_path {
            return Err(RuntimeError::BindingRequest(
                "UI activation path is not a local token route".to_owned(),
            ));
        }
        let link = &self.link;
        let prior = link.session.borrow().clone();
        let restore = |prior: &Option<String>| {
            *link.session.borrow_mut() = prior.clone();
        };
        let deadline = Instant::now() + ACTIVATION_DEADLINE;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                restore(&prior);
                return Err(RuntimeError::Network {
                    path: launch_path.to_owned(),
                    message: "UI activation could not be observed before its recovery deadline"
                        .to_owned(),
                });
            }
            let attempt_timeout = remaining.min(ACTIVATION_ATTEMPT);
            restore(&prior);
            let request = link.get_request(launch_path, None)?;
            let unknown = match tokio::time::timeout(attempt_timeout, request.send()).await {
                Err(_) => "activation request timed out before an outcome was observed".to_owned(),
                Ok(Ok(response))
                    if response.status().is_success() || response.status().is_redirection() =>
                {
                    let session_id = match expected {
                        Some(session_id) => session_id.to_owned(),
                        None => match cookie_session(&response) {
                            Some(session_id) => session_id,
                            None => {
                                restore(&prior);
                                return Err(RuntimeError::BindingRequest(
                                    "UI activation did not name the session it created".to_owned(),
                                ));
                            }
                        },
                    };
                    if let Err(error) = link.adopt(&session_id) {
                        restore(&prior);
                        return Err(error);
                    }
                    let observation_timeout = deadline
                        .saturating_duration_since(Instant::now())
                        .min(ACTIVATION_ATTEMPT);
                    match tokio::time::timeout(observation_timeout, link.current()).await {
                        Ok(Ok((current, session))) if session.session_id == session_id => {
                            return Ok(EstablishedSession {
                                session_id,
                                current,
                            });
                        }
                        Ok(Ok(_)) => {
                            restore(&prior);
                            return Err(RuntimeError::BindingRequest(
                                "UI activation authenticated a different session".to_owned(),
                            ));
                        }
                        Ok(Err(error)) => {
                            format!("activation committed; observation failed: {error}")
                        }
                        Err(_) => "activation committed; session observation timed out".to_owned(),
                    }
                }
                Ok(Ok(response)) if response.status().is_client_error() => {
                    restore(&prior);
                    return Err(RuntimeError::Daemon {
                        path: launch_path.to_owned(),
                        status: response.status().as_u16(),
                        message: "UI session activation refused".to_owned(),
                    });
                }
                Ok(Ok(response)) => format!(
                    "activation server outcome was uncertain (HTTP {})",
                    response.status().as_u16()
                ),
                Ok(Err(error)) => format!("activation contact failed: {error}"),
            };
            if Instant::now() >= deadline {
                restore(&prior);
                return Err(RuntimeError::Network {
                    path: launch_path.to_owned(),
                    message: unknown,
                });
            }
            tokio::time::sleep(ACTIVATION_RETRY_PAUSE).await;
        }
    }

    async fn adopt_credential(&self, credential: &str) -> Result<EstablishedSession, RuntimeError> {
        let prior = self.link.session.borrow().clone();
        self.link.adopt(credential)?;
        match self.link.current().await {
            Ok((current, session)) if session.session_id == credential => Ok(EstablishedSession {
                session_id: session.session_id,
                current,
            }),
            Ok(_) => {
                *self.link.session.borrow_mut() = prior;
                Err(RuntimeError::BindingRequest(
                    "authenticated UI session did not match the supplied credential".to_owned(),
                ))
            }
            Err(error) => {
                *self.link.session.borrow_mut() = prior;
                Err(error)
            }
        }
    }
}

impl Auth for NativeAuth {
    async fn establish(&self, mode: EstablishMode) -> Result<EstablishedSession, RuntimeError> {
        match mode {
            EstablishMode::Fresh => self.mint_fresh().await,
            EstablishMode::Adopt(credential) => self.adopt_credential(&credential).await,
            EstablishMode::CookiePresent => {
                if self.link.session.borrow().is_none() {
                    return Err(RuntimeError::BindingRequest(
                        "no UI session credential is held".to_owned(),
                    ));
                }
                let (current, session) = self.link.current().await?;
                Ok(EstablishedSession {
                    session_id: session.session_id,
                    current,
                })
            }
        }
    }

    async fn redeem(&self, launch_url: &str) -> Result<EstablishedSession, RuntimeError> {
        let launch_path = self.launch_path(launch_url)?;
        self.redeem_path(&launch_path, None).await
    }

    fn replacement(&self) -> ReplacementMode {
        ReplacementMode::InPlace
    }
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// Owner-private files, one per key, named by the SHA-256 of the key. The
/// runtime already keeps the session id out of its keys for a store that says
/// [`Store::hashes_session_keys`].
pub struct FileStore {
    root: PathBuf,
}

impl FileStore {
    fn path_for(&self, key: &str) -> PathBuf {
        let digest = Sha256::digest(key.as_bytes());
        self.root.join(format!("{digest:x}"))
    }
}

impl Store for FileStore {
    fn get(&self, key: &str) -> Option<String> {
        std::fs::read_to_string(self.path_for(key)).ok()
    }

    fn set(&self, key: &str, value: &str) -> Result<(), RuntimeError> {
        lillux::atomic_write_private(&self.path_for(key), value.as_bytes())
            .map_err(|_| RuntimeError::StoreWrite)
    }

    fn remove(&self, key: &str) {
        let _ = lillux::remove_file_durable(&self.path_for(key));
    }

    fn hashes_session_keys(&self) -> bool {
        true
    }
}

// ---------------------------------------------------------------------------
// Platform
// ---------------------------------------------------------------------------

/// The native host: one daemon connection, tokio timers and local tasks, and
/// private files.
pub struct NativePlatform {
    clock: NativeClock,
    spawner: NativeSpawner,
    transport: NativeTransport,
    auth: NativeAuth,
    store: FileStore,
}

impl NativePlatform {
    /// Discover the daemon under the app root (`RYEOS_APP_ROOT`, else the
    /// user data directory), resolve the signing identity and bind the
    /// audience. `mint` names the presentation a [`EstablishMode::Fresh`]
    /// session is minted for; a platform that only adopts or resumes passes
    /// none.
    pub async fn connect(mint: Option<MintRequest>) -> Result<Self, ConnectError> {
        let app_root = app_root().ok_or(ConnectError::NoSystemDir)?;
        // The link is this app root's own daemon unless the URL is overridden,
        // in which case it may reach any node.
        let local_link = std::env::var_os("RYEOSD_URL").is_none();
        let mut base_url = resolve_daemon_url(&app_root).await?;
        let signer = Signer::resolve(&app_root).ok();
        let local_lane = local_link
            && signer
                .as_ref()
                .is_some_and(|signer| is_configured_local_operator(&app_root, &signer.fingerprint));
        // Discovery and signed requests share one normalized base and both
        // refuse redirects; the configured origin cannot move between them.
        let audience = if signer.is_some() {
            let discovered = discover_audience(&base_url).await?;
            base_url = discovered.base_url;
            discovered.principal_id
        } else {
            String::new()
        };
        let link = Rc::new(Link {
            base_url,
            audience,
            signer,
            http: signed_client()?,
            session: RefCell::new(None),
        });
        Ok(Self {
            clock: NativeClock,
            spawner: NativeSpawner,
            transport: NativeTransport { link: link.clone() },
            auth: NativeAuth {
                link,
                mint,
                local_lane,
            },
            store: FileStore {
                root: app_root.join("ui-retention"),
            },
        })
    }
}

impl Platform for NativePlatform {
    type Clock = NativeClock;
    type Spawner = NativeSpawner;
    type Transport = NativeTransport;
    type Auth = NativeAuth;
    type Store = FileStore;

    fn clock(&self) -> &NativeClock {
        &self.clock
    }

    fn spawner(&self) -> &NativeSpawner {
        &self.spawner
    }

    fn transport(&self) -> &NativeTransport {
        &self.transport
    }

    fn auth(&self) -> &NativeAuth {
        &self.auth
    }

    fn store(&self) -> &FileStore {
        &self.store
    }

    fn random_bytes(&self, out: &mut [u8]) {
        rand::rngs::OsRng.fill_bytes(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A local server that answers once with `body`. `declared` is the
    /// Content-Length to send (`None` for none, closing the connection to end
    /// the body); a declared length longer than the body is then held open.
    async fn serve_body(body: Vec<u8>, declared: Option<u64>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut request = vec![0u8; 4096];
            let _ = stream.read(&mut request).await;
            let length = declared
                .map(|declared| format!("content-length: {declared}\r\n"))
                .unwrap_or_default();
            let head = format!("HTTP/1.1 200 OK\r\n{length}connection: close\r\n\r\n");
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.flush().await;
            if declared.is_some_and(|declared| declared > body.len() as u64) {
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        });
        format!("http://127.0.0.1:{port}/answer")
    }

    async fn fetch(url: &str) -> reqwest::Response {
        signed_client().unwrap().get(url).send().await.unwrap()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn an_oversized_text_body_is_refused_before_it_is_decoded() {
        // Not UTF-8, so any decode would fail as unreadable instead.
        let body = vec![0xff_u8; 17];
        let url = serve_body(body, None).await;
        let error = bounded_text("/answer", fetch(&url).await, 16)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            RuntimeError::ResponseTooLarge {
                code: "response_too_large",
                path: "/answer".to_owned(),
                limit_bytes: 16,
            }
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_text_body_exactly_at_the_limit_is_accepted() {
        let url = serve_body(vec![b'a'; 16], None).await;
        let text = bounded_text("/answer", fetch(&url).await, 16)
            .await
            .unwrap();
        assert_eq!(text.len(), 16);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_declared_length_over_the_limit_is_refused_without_reading_the_body() {
        let url = serve_body(b"{".to_vec(), Some(17)).await;
        let error = tokio::time::timeout(
            Duration::from_secs(30),
            bounded_bytes("/answer", fetch(&url).await, 16),
        )
        .await
        .expect("the declared length is refused without waiting for the body")
        .unwrap_err();
        assert_eq!(error, RuntimeError::response_too_large("/answer", 16));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_bytes_body_over_its_limit_is_a_typed_refusal_and_at_the_limit_is_read() {
        let over = serve_body(vec![1u8; 9], Some(9)).await;
        let error = bounded_bytes("/answer", fetch(&over).await, 8)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            RuntimeError::ResponseTooLarge { limit_bytes: 8, .. }
        ));
        let at = serve_body(vec![1u8; 8], Some(8)).await;
        assert_eq!(
            bounded_bytes("/answer", fetch(&at).await, 8).await.unwrap(),
            vec![1u8; 8]
        );
    }

    #[test]
    fn seat_history_requires_an_actual_sse_response() {
        use reqwest::StatusCode;
        use reqwest::header::HeaderValue;

        let sse = HeaderValue::from_static("text/event-stream; charset=utf-8");
        let json = HeaderValue::from_static("application/json");
        let lookalike = HeaderValue::from_static("text/event-streaming");
        assert!(seat_history_stream_response(
            StatusCode::OK,
            Some(&sse),
            None
        ));
        assert!(seat_history_stream_response(
            StatusCode::OK,
            Some(&sse),
            Some(42)
        ));
        assert!(!seat_history_stream_response(
            StatusCode::NO_CONTENT,
            Some(&sse),
            None
        ));
        assert!(!seat_history_stream_response(
            StatusCode::OK,
            Some(&sse),
            Some(0)
        ));
        assert!(!seat_history_stream_response(
            StatusCode::OK,
            Some(&json),
            None
        ));
        assert!(!seat_history_stream_response(
            StatusCode::OK,
            Some(&lookalike),
            None
        ));
        assert!(!seat_history_stream_response(StatusCode::OK, None, None));
    }

    #[test]
    fn credentials_are_bounded_transport_tokens() {
        assert!(bounded_token("live-123"));
        assert!(!bounded_token(""));
        assert!(!bounded_token("bad/token"));
        assert!(!bounded_token(&"a".repeat(65)));
    }

    /// A throwaway app root under the temp directory, removed when dropped.
    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new() -> Self {
            let mut tag = [0u8; 8];
            rand::rngs::OsRng.fill_bytes(&mut tag);
            let path = std::env::temp_dir().join(format!(
                "ryeos-native-auth-{}",
                tag.iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn app_root_with_genesis(body: &str) -> TempRoot {
        let root = TempRoot::new();
        let path = root.path().join(OPERATOR_GENESIS);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
        root
    }

    #[test]
    fn only_the_configured_operator_of_this_app_root_gets_the_local_lane() {
        let fp = "ab".repeat(32);
        let root = app_root_with_genesis(
            &serde_json::json!({"schema": OPERATOR_GENESIS_SCHEMA, "operator_fingerprint": fp})
                .to_string(),
        );
        assert!(is_configured_local_operator(root.path(), &fp));
        // Another key, and the same key written another way: the daemon
        // compares `fp:<fingerprint>` exactly, so this does too.
        assert!(!is_configured_local_operator(root.path(), &"cd".repeat(32)));
        assert!(!is_configured_local_operator(
            root.path(),
            &fp.to_uppercase()
        ));
    }

    #[test]
    fn a_missing_foreign_or_oversized_record_is_never_the_local_lane() {
        let fp = "ab".repeat(32);
        let empty = TempRoot::new();
        assert!(!is_configured_local_operator(empty.path(), &fp));
        let wrong_schema = app_root_with_genesis(
            &serde_json::json!({"schema": "ryeos/operator-genesis/v0", "operator_fingerprint": fp})
                .to_string(),
        );
        assert!(!is_configured_local_operator(wrong_schema.path(), &fp));
        let no_field = app_root_with_genesis(
            &serde_json::json!({"schema": OPERATOR_GENESIS_SCHEMA}).to_string(),
        );
        assert!(!is_configured_local_operator(no_field.path(), &fp));
        let garbage = app_root_with_genesis("not json");
        assert!(!is_configured_local_operator(garbage.path(), &fp));
        let oversized = app_root_with_genesis(&format!(
            "{{\"schema\":\"{OPERATOR_GENESIS_SCHEMA}\",\"operator_fingerprint\":\"{fp}\",\"pad\":\"{}\"}}",
            "x".repeat(MAX_OPERATOR_GENESIS_BYTES as usize)
        ));
        assert!(!is_configured_local_operator(oversized.path(), &fp));
    }

    #[test]
    fn the_local_lane_names_no_hosted_principal_and_every_other_mint_names_the_signer() {
        let fp = "ab".repeat(32);
        assert_eq!(mint_user_principal(true, Some(&fp)), None);
        assert_eq!(
            mint_user_principal(false, Some(&fp)),
            Some(format!("fp:{fp}"))
        );
        assert_eq!(mint_user_principal(false, None), None);
    }

    fn auth_for(base_url: &str) -> NativeAuth {
        NativeAuth {
            link: Rc::new(Link {
                base_url: base_url.to_owned(),
                audience: String::new(),
                signer: None,
                http: ryeos_http_egress::client_builder()
                    .build()
                    .expect("the HTTP client builds"),
                session: RefCell::new(None),
            }),
            mint: None,
            local_lane: false,
        }
    }

    #[test]
    fn launch_path_accepts_bind_and_public_origins() {
        let auth = auth_for("http://127.0.0.1:8080");
        let route = "/ui/launch/tok-1";
        assert_eq!(auth.launch_path(route).unwrap(), route);
        assert_eq!(
            auth.launch_path("http://127.0.0.1:8080/ui/launch/tok-1")
                .unwrap(),
            route
        );
        assert_eq!(
            auth.launch_path("https://node.example.org/ui/launch/tok-1")
                .unwrap(),
            route
        );
        assert!(auth.launch_path("https://node.example.org/other").is_err());
        assert!(auth.launch_path("not a url").is_err());
    }

    #[test]
    fn store_names_files_by_key_hash_only() {
        let store = FileStore {
            root: PathBuf::from("/nonexistent"),
        };
        let path = store.path_for("ryeos.ui.seat.pending.v2:abc:p%2F1");
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(name.len(), 64);
        assert!(name.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(store.hashes_session_keys());
    }
}
