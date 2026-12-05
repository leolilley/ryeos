//! `ryeos agent`, `ryeos unlock`, `ryeos lock`: the per-user wallet agent.
//!
//! The agent is a per-user process that holds unlocked person-key seeds in
//! memory only. It listens on an owner-private socket under the user's runtime
//! directory (see `lillux::wallet_host`), and the kernel's peer credentials
//! admit only the same user. Its operations are closed: sign by domain, unlock,
//! list, lock, logout and status. It has no operation that returns key bytes
//! and none that signs bytes the caller built: it builds the signed bytes from
//! the domain and the payload itself.
//!
//! Authority-bearing signing domains ask for the key's password again even
//! while the wallet is unlocked (step-up); which domains those are comes from
//! `ryeos_client_transport::wallet::domains`, where any domain not classified
//! as routine is step-up.
//!
//! The wallet locks after an idle period and after an absolute lifetime (30
//! minutes and 12 hours by default, changeable in the local config file), on
//! `ryeos lock`, on `ryeos agent stop`, and when the session's runtime
//! directory goes away. Locking drops every seed, which zeroes it. The journal
//! keeps the time, the requesting process's pid and executable, the domain and
//! a digest of the payload for each signature; it never holds a payload.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use clap::Parser;
use lillux::crypto::Signer as _;
use lillux::crypto::key_file::{self, KeyFileAlgorithm, Unlock};
use lillux::wallet_host::{
    Accepted, AgentConnection, AgentListener, LockedSeed, PeerIdentity, ProcessHardening,
};
use ryeos_client_transport::wallet::domains::{ITEM_DOMAIN, frame, requires_step_up};
use ryeos_client_transport::wallet::prompt::{PasswordPrompt, TerminalPrompt, refusal_of};
use ryeos_client_transport::wallet::protocol::{Request, ok_frame, refusal_frame};
use ryeos_client_transport::wallet::{
    WALLET_AGENT_UNAVAILABLE, WALLET_KEY_UNUSABLE, WALLET_LOCKED, WALLET_STEP_UP_REQUIRED,
    WalletRefusal, client,
};
use serde_json::{Value, json};

use crate::lifecycle_commands::parse_or_render_help;

/// How long the wallet stays unlocked with no signature, by default.
pub const DEFAULT_IDLE: Duration = Duration::from_secs(30 * 60);
/// How long the wallet stays unlocked at most, by default.
pub const DEFAULT_ABSOLUTE: Duration = Duration::from_secs(12 * 60 * 60);
/// Wrong passwords in a row after which the wallet locks itself.
const MAX_PASSWORD_FAILURES: u32 = 5;
/// Signatures the journal keeps in memory for `status`.
const JOURNAL_KEPT: usize = 64;

/// The wallet's lifetimes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentConfig {
    pub idle: Duration,
    pub absolute: Duration,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            idle: DEFAULT_IDLE,
            absolute: DEFAULT_ABSOLUTE,
        }
    }
}

impl AgentConfig {
    /// Read `{"idle_minutes": N, "absolute_hours": N}`. Both are optional,
    /// both must be positive (there is no "never"), and the idle period may
    /// not exceed the absolute one.
    pub fn from_json(text: &str) -> Result<Self> {
        let value: Value = serde_json::from_str(text).context("the agent config is not JSON")?;
        let object = value
            .as_object()
            .context("the agent config is not a JSON object")?;
        for key in object.keys() {
            if key != "idle_minutes" && key != "absolute_hours" {
                bail!("the agent config has an unknown field `{key}`");
            }
        }
        let positive = |name: &str| -> Result<Option<u64>> {
            match object.get(name) {
                None => Ok(None),
                Some(field) => match field.as_u64() {
                    Some(number) if number > 0 => Ok(Some(number)),
                    _ => bail!("`{name}` must be a positive whole number"),
                },
            }
        };
        let defaults = Self::default();
        let idle = positive("idle_minutes")?
            .map(|minutes| Duration::from_secs(minutes.saturating_mul(60)))
            .unwrap_or(defaults.idle);
        let absolute = positive("absolute_hours")?
            .map(|hours| Duration::from_secs(hours.saturating_mul(3600)))
            .unwrap_or(defaults.absolute);
        if idle > absolute {
            bail!("the idle period is longer than the absolute lifetime");
        }
        Ok(Self { idle, absolute })
    }

    /// The local config: `ryeos/agent.json` under the user's config directory,
    /// or the defaults when there is none.
    pub fn load() -> Result<Self> {
        let Some(path) = dirs::config_dir().map(|dir| dir.join("ryeos").join("agent.json")) else {
            return Ok(Self::default());
        };
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("read the agent config {}", path.display()))?;
        Self::from_json(&text).with_context(|| format!("agent config {}", path.display()))
    }
}

struct Held {
    fingerprint: String,
    role: String,
    key_path: PathBuf,
    seed: LockedSeed,
}

struct JournalEntry {
    at: String,
    pid: u32,
    executable: String,
    domain: String,
    digest: String,
}

/// What the serving loop does after a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Continue,
    Exit,
}

/// The wallet's state and its rules. It owns no socket, so the lifetimes and
/// the refusals are tested without one.
pub struct AgentState {
    config: AgentConfig,
    hardening: ProcessHardening,
    held: Vec<Held>,
    unlocked_since: Option<Instant>,
    last_used: Instant,
    failures: u32,
    locked_by: Option<&'static str>,
    journal: VecDeque<JournalEntry>,
}

impl AgentState {
    pub fn new(config: AgentConfig, hardening: ProcessHardening, now: Instant) -> Self {
        Self {
            config,
            hardening,
            held: Vec::new(),
            unlocked_since: None,
            last_used: now,
            failures: 0,
            locked_by: None,
            journal: VecDeque::new(),
        }
    }

    /// Forget every key. Each seed is zeroed as it drops.
    pub fn lock(&mut self, reason: &'static str) {
        if !self.held.is_empty() {
            self.locked_by = Some(reason);
        }
        self.held.clear();
        self.unlocked_since = None;
        self.failures = 0;
    }

    pub fn is_unlocked(&self) -> bool {
        !self.held.is_empty()
    }

    /// Apply the idle and absolute lifetimes. Returns the reason when this
    /// call locked the wallet.
    pub fn tick(&mut self, now: Instant) -> Option<&'static str> {
        if self.held.is_empty() {
            return None;
        }
        if let Some(since) = self.unlocked_since
            && now.saturating_duration_since(since) >= self.config.absolute
        {
            self.lock("absolute");
            return Some("absolute");
        }
        if now.saturating_duration_since(self.last_used) >= self.config.idle {
            self.lock("idle");
            return Some("idle");
        }
        None
    }

    fn password_failed(&mut self, error: &anyhow::Error) -> WalletRefusal {
        self.failures += 1;
        if self.failures >= MAX_PASSWORD_FAILURES {
            self.lock("failed_attempts");
            return WalletRefusal::new(
                WALLET_LOCKED,
                "too many wrong passwords in a row; the wallet is locked",
            );
        }
        refusal_of(error)
    }

    /// Serve one request from `peer`.
    pub fn handle(
        &mut self,
        request: Request,
        peer: &PeerIdentity,
        now: Instant,
    ) -> (Result<Value, WalletRefusal>, Outcome) {
        self.tick(now);
        match request {
            Request::Sign {
                domain,
                payload,
                fingerprint,
                step_up_password,
            } => (
                self.sign(
                    &domain,
                    &payload,
                    &fingerprint,
                    step_up_password.as_deref().map(Vec::as_slice),
                    peer,
                    now,
                ),
                Outcome::Continue,
            ),
            Request::SignItems {
                digests,
                fingerprint,
                step_up_password,
            } => (
                self.sign_items(
                    &digests,
                    &fingerprint,
                    step_up_password.as_deref().map(Vec::as_slice),
                    peer,
                    now,
                ),
                Outcome::Continue,
            ),
            Request::Unlock { key_path, password } => (
                self.unlock(&key_path, password.as_slice(), now),
                Outcome::Continue,
            ),
            Request::List => (Ok(self.list()), Outcome::Continue),
            Request::Lock => {
                self.lock("command");
                (Ok(json!({ "locked": true })), Outcome::Continue)
            }
            Request::Logout => {
                self.lock("logout");
                (Ok(json!({ "stopped": true })), Outcome::Exit)
            }
            Request::Status => (Ok(self.status(now)), Outcome::Continue),
        }
    }

    fn sign(
        &mut self,
        domain: &str,
        payload: &[u8],
        fingerprint: &str,
        step_up_password: Option<&[u8]>,
        peer: &PeerIdentity,
        now: Instant,
    ) -> Result<Value, WalletRefusal> {
        // The agent builds the signed bytes from the domain and the payload;
        // a domain it does not know is refused before anything else.
        let framed = frame(domain, payload)?;
        let Some(index) = self
            .held
            .iter()
            .position(|held| held.fingerprint == fingerprint)
        else {
            return Err(WalletRefusal::new(
                WALLET_LOCKED,
                match self.locked_by {
                    Some(reason) => format!("the wallet is locked ({reason}); run `ryeos unlock`"),
                    None => {
                        format!("the wallet does not hold key {fingerprint}; run `ryeos unlock`")
                    }
                },
            ));
        };
        if requires_step_up(domain) {
            let Some(password) = step_up_password else {
                return Err(WalletRefusal::new(
                    WALLET_STEP_UP_REQUIRED,
                    format!("signing under `{domain}` needs the password again"),
                ));
            };
            let key_path = self.held[index].key_path.clone();
            if let Err(error) =
                key_file::open_path(&key_path, &Unlock::none().with_password(password))
            {
                return Err(self.password_failed(&error));
            }
            self.failures = 0;
        }
        let key = lillux::crypto::signing_key_from_seed(self.held[index].seed.seed());
        let signature = key.sign(&framed);
        self.last_used = now;
        if self.journal.len() == JOURNAL_KEPT {
            self.journal.pop_front();
        }
        self.journal.push_back(JournalEntry {
            at: lillux::time::iso8601_now(),
            pid: peer.pid,
            executable: peer.executable.clone(),
            domain: domain.to_owned(),
            digest: lillux::sha256_hex(payload),
        });
        Ok(json!({ "signature": B64.encode(signature.to_bytes()) }))
    }

    /// Sign a batch of item content hashes under the item domain. Every
    /// digest is checked before anything is signed; the password is checked
    /// once for the whole batch; each digest is journalled.
    fn sign_items(
        &mut self,
        digests: &[String],
        fingerprint: &str,
        step_up_password: Option<&[u8]>,
        peer: &PeerIdentity,
        now: Instant,
    ) -> Result<Value, WalletRefusal> {
        let framed = digests
            .iter()
            .map(|digest| frame(ITEM_DOMAIN, digest.as_bytes()))
            .collect::<Result<Vec<_>, _>>()?;
        let Some(index) = self
            .held
            .iter()
            .position(|held| held.fingerprint == fingerprint)
        else {
            return Err(WalletRefusal::new(
                WALLET_LOCKED,
                "the wallet does not hold this key; run `ryeos unlock`",
            ));
        };
        if requires_step_up(ITEM_DOMAIN) {
            let Some(password) = step_up_password else {
                return Err(WalletRefusal::new(
                    WALLET_STEP_UP_REQUIRED,
                    "signing items needs the password again",
                ));
            };
            let key_path = self.held[index].key_path.clone();
            if let Err(error) =
                key_file::open_path(&key_path, &Unlock::none().with_password(password))
            {
                return Err(self.password_failed(&error));
            }
            self.failures = 0;
        }
        let key = lillux::crypto::signing_key_from_seed(self.held[index].seed.seed());
        let mut signatures = Vec::with_capacity(framed.len());
        for (digest, bytes) in digests.iter().zip(&framed) {
            signatures.push(B64.encode(key.sign(bytes).to_bytes()));
            if self.journal.len() == JOURNAL_KEPT {
                self.journal.pop_front();
            }
            self.journal.push_back(JournalEntry {
                at: lillux::time::iso8601_now(),
                pid: peer.pid,
                executable: peer.executable.clone(),
                domain: ITEM_DOMAIN.to_owned(),
                digest: digest.clone(),
            });
        }
        self.last_used = now;
        Ok(json!({ "signatures": signatures }))
    }

    fn unlock(
        &mut self,
        key_path: &str,
        password: &[u8],
        now: Instant,
    ) -> Result<Value, WalletRefusal> {
        let path = PathBuf::from(key_path);
        if !path.is_absolute() {
            return Err(WalletRefusal::new(
                WALLET_KEY_UNUSABLE,
                "the key path must be absolute",
            ));
        }
        let opened = match key_file::open_path(&path, &Unlock::none().with_password(password)) {
            Ok(opened) => opened,
            Err(error) => return Err(self.password_failed(&error)),
        };
        if opened.algorithm != KeyFileAlgorithm::Ed25519 {
            return Err(WalletRefusal::new(
                WALLET_KEY_UNUSABLE,
                "the key file does not hold an Ed25519 key",
            ));
        }
        let fingerprint = lillux::crypto::fingerprint(
            &lillux::crypto::signing_key_from_seed(opened.seed()).verifying_key(),
        );
        let held = Held {
            fingerprint: fingerprint.clone(),
            role: opened.role.clone(),
            key_path: path,
            seed: LockedSeed::new(opened.seed()),
        };
        let memory_locked = held.seed.is_locked();
        match self
            .held
            .iter()
            .position(|existing| existing.fingerprint == fingerprint)
        {
            Some(index) => self.held[index] = held,
            None => self.held.push(held),
        }
        if self.unlocked_since.is_none() {
            self.unlocked_since = Some(now);
        }
        self.last_used = now;
        self.failures = 0;
        self.locked_by = None;
        Ok(json!({
            "fingerprint": fingerprint,
            "role": opened.role,
            "memory_locked": memory_locked,
        }))
    }

    fn list(&self) -> Value {
        json!({
            "keys": self
                .held
                .iter()
                .map(|held| json!({ "fingerprint": held.fingerprint, "role": held.role }))
                .collect::<Vec<_>>(),
        })
    }

    fn status(&self, now: Instant) -> Value {
        let remaining = |limit: Duration, since: Instant| {
            limit
                .saturating_sub(now.saturating_duration_since(since))
                .as_secs()
        };
        let unlocked = self.is_unlocked();
        json!({
            "state": if unlocked { "unlocked" } else { "locked" },
            "locked_by": if unlocked { Value::Null } else { json!(self.locked_by) },
            "keys": self.held.len(),
            "idle_timeout_secs": self.config.idle.as_secs(),
            "absolute_timeout_secs": self.config.absolute.as_secs(),
            "idle_remaining_secs": if unlocked { json!(remaining(self.config.idle, self.last_used)) } else { Value::Null },
            "absolute_remaining_secs": match self.unlocked_since {
                Some(since) if unlocked => json!(remaining(self.config.absolute, since)),
                _ => Value::Null,
            },
            "hardening": {
                "core_dumps_disabled": self.hardening.core_dumps_disabled,
                "debugger_attach_blocked": self.hardening.debugger_attach_blocked,
                "keys_memory_locked": self.held.iter().filter(|held| held.seed.is_locked()).count(),
                "keys_held": self.held.len(),
            },
            "recent_signatures": self
                .journal
                .iter()
                .map(|entry| json!({
                    "at": entry.at,
                    "pid": entry.pid,
                    "executable": entry.executable,
                    "domain": entry.domain,
                    "payload_digest": entry.digest,
                }))
                .collect::<Vec<_>>(),
        })
    }
}

fn serve_connection(
    state: &mut AgentState,
    connection: &mut AgentConnection,
    now: Instant,
) -> Outcome {
    let peer = connection.peer().clone();
    let Ok(received) = connection.read_frame() else {
        return Outcome::Continue;
    };
    let (response, outcome) = match Request::from_frame(&received) {
        Ok(request) => state.handle(request, &peer, now),
        Err(refusal) => (Err(refusal), Outcome::Continue),
    };
    drop(received);
    let bytes = match response {
        Ok(result) => ok_frame(result),
        Err(refusal) => refusal_frame(&refusal),
    };
    let _ = connection.write_frame(&bytes);
    outcome
}

/// Run the agent until it is told to stop or its session ends.
pub fn serve(config: AgentConfig) -> Result<()> {
    let hardening = lillux::wallet_host::harden_secret_process();
    let listener = AgentListener::bind_default()?;
    eprintln!(
        "ryeos agent: listening at {} (core dumps disabled: {}, debugger attach blocked: {})",
        listener.path().display(),
        hardening.core_dumps_disabled,
        hardening.debugger_attach_blocked
    );
    let mut state = AgentState::new(config, hardening, Instant::now());
    loop {
        match listener.accept_timeout(Duration::from_secs(1))? {
            Accepted::Idle => {}
            Accepted::Refused(peer) => {
                eprintln!(
                    "ryeos agent: refused a connection from uid {} (pid {}, {})",
                    peer.uid, peer.pid, peer.executable
                );
            }
            Accepted::Connection(mut connection) => {
                if serve_connection(&mut state, &mut connection, Instant::now()) == Outcome::Exit {
                    break;
                }
            }
        }
        if let Some(reason) = state.tick(Instant::now()) {
            eprintln!("ryeos agent: locked ({reason})");
        }
        if !listener.endpoint_present() {
            state.lock("session_ended");
            eprintln!("ryeos agent: the session's runtime directory is gone; locked and stopping");
            break;
        }
    }
    Ok(())
}

fn socket_path() -> Result<PathBuf> {
    lillux::wallet_host::default_agent_socket_path()
}

fn no_agent() -> anyhow::Error {
    anyhow::Error::from(WalletRefusal::new(
        WALLET_AGENT_UNAVAILABLE,
        "no agent is running for this user; start one with `ryeos agent`",
    ))
}

/// Start an agent in the background and wait for its endpoint. Used by
/// `ryeos unlock` when none is running.
fn start_agent(socket: &Path) -> Result<()> {
    let executable = std::env::current_exe().context("find this executable to start the agent")?;
    lillux::wallet_host::spawn_detached(&executable, &["agent"])?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if client::agent_listens(socket).map_err(anyhow::Error::from)? {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(no_agent())
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos agent",
    about = "Run the per-user signing agent, or ask a running one for its status or stop it",
    long_about = "`ryeos agent` runs the agent in this terminal: a per-user process that holds unlocked person keys in memory and signs for the commands you run, so each command does not ask for your password. `ryeos agent status` shows whether it is locked or unlocked, its lifetimes, its hardening and the recent signatures (time, process, domain and a digest, never the payload). `ryeos agent stop` locks it and ends it. It listens only on a private socket under your runtime directory and admits only your own user. It never hands out a key: it signs, and it builds the bytes it signs from a domain and a payload. Idle and absolute lifetimes default to 30 minutes and 12 hours and can be set in `ryeos/agent.json` under your config directory.",
    no_binary_name = true
)]
struct AgentArgs {
    /// `status` or `stop`; with none, run the agent.
    verb: Option<String>,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

pub fn run_agent(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<AgentArgs>(argv, console)? else {
        return Ok(());
    };
    match args.verb.as_deref() {
        None => serve(AgentConfig::load()?),
        Some("status") => {
            let socket = socket_path()?;
            if !client::agent_listens(&socket).map_err(anyhow::Error::from)? {
                console.text("no agent is running for this user\n")?;
                return Ok(());
            }
            let status = client::call(&socket, &Request::Status).map_err(anyhow::Error::from)?;
            console.text(&format!("{}\n", serde_json::to_string_pretty(&status)?))?;
            Ok(())
        }
        Some("stop") => {
            let socket = socket_path()?;
            if !client::agent_listens(&socket).map_err(anyhow::Error::from)? {
                console.text("no agent is running for this user\n")?;
                return Ok(());
            }
            client::call(&socket, &Request::Logout).map_err(anyhow::Error::from)?;
            console.text("the agent is locked and stopped\n")?;
            Ok(())
        }
        Some(other) => bail!("`ryeos agent {other}` is not a verb; use `status` or `stop`"),
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos unlock",
    about = "Unlock a person key in the running agent",
    long_about = "Asks for the key's password at the terminal (no echo) and hands it to the running agent, which opens the key file and holds the key in memory until it locks. The key is the one RYEOS_CLIENT_KEY selects, or the operator key under the app root, unless --key names a key file. If no agent is running, it starts one in the background first.",
    no_binary_name = true
)]
struct UnlockArgs {
    /// The key file to unlock; defaults to the client key.
    #[arg(long)]
    key: Option<PathBuf>,

    #[arg(long)]
    app_root: Option<PathBuf>,
}

pub fn run_unlock(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<UnlockArgs>(argv, console)? else {
        return Ok(());
    };
    let path = match args.key {
        Some(path) => path,
        None => {
            let app_root = ryeos_node::NodeConfig::load_local(args.app_root)?.app_root;
            crate::transport::signing::client_signing_key_path(&app_root)?
        }
    };
    let path =
        std::path::absolute(&path).with_context(|| format!("make {} absolute", path.display()))?;
    let public = crate::person_key::public_of(&path)?;
    let socket = socket_path()?;
    if !client::agent_listens(&socket).map_err(anyhow::Error::from)? {
        start_agent(&socket)?;
    }
    let password = TerminalPrompt
        .password(&format!(
            "{} ({})",
            path.display(),
            &public.fingerprint[..12]
        ))
        .map_err(anyhow::Error::from)?;
    let result = client::unlock(&socket, &path, &password).map_err(anyhow::Error::from)?;
    console.text(&format!(
        "unlocked {} ({})\n",
        result["fingerprint"]
            .as_str()
            .unwrap_or(&public.fingerprint),
        result["role"].as_str().unwrap_or("key")
    ))?;
    Ok(())
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos lock",
    about = "Lock the agent: forget every unlocked key",
    long_about = "Tells the running agent to forget every key it holds; each seed is zeroed. The agent keeps running and stays locked until `ryeos unlock`. With no agent running there is nothing unlocked, and this says so.",
    no_binary_name = true
)]
struct LockArgs {}

pub fn run_lock(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(_args) = parse_or_render_help::<LockArgs>(argv, console)? else {
        return Ok(());
    };
    let socket = socket_path()?;
    if !client::agent_listens(&socket).map_err(anyhow::Error::from)? {
        console.text("no agent is running; nothing is unlocked\n")?;
        return Ok(());
    }
    client::call(&socket, &Request::Lock).map_err(anyhow::Error::from)?;
    console.text("locked\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use lillux::crypto::key_file::SlotSpec;
    use lillux::wallet_host::Zeroizing;
    use ryeos_client_transport::wallet::WALLET_PASSWORD_WRONG;
    use ryeos_client_transport::wallet::domains::{
        Framing, HTTP_REQUEST_DOMAIN, KEY_LINK_DOMAIN, NOT_STEP_UP, SIGNING_DOMAINS,
    };

    use super::*;

    fn peer() -> PeerIdentity {
        PeerIdentity {
            pid: 4242,
            uid: 1000,
            executable: "/usr/bin/ryeos".to_owned(),
        }
    }

    fn hardening() -> ProcessHardening {
        ProcessHardening {
            core_dumps_disabled: true,
            debugger_attach_blocked: true,
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        path: PathBuf,
        key: lillux::crypto::SigningKey,
        fingerprint: String,
    }

    fn fixture(password: &[u8]) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let key = lillux::crypto::generate_signing_key();
        let path = dir.path().join("operator.key");
        key_file::create_path(
            &path,
            KeyFileAlgorithm::Ed25519,
            &key.to_bytes(),
            "operator",
            &[SlotSpec::password(password)],
        )
        .unwrap();
        let fingerprint = lillux::crypto::fingerprint(&key.verifying_key());
        Fixture {
            _dir: dir,
            path,
            key,
            fingerprint,
        }
    }

    fn unlocked(fx: &Fixture, now: Instant) -> AgentState {
        let mut state = AgentState::new(AgentConfig::default(), hardening(), now);
        let (result, _) = state.handle(
            Request::Unlock {
                key_path: fx.path.display().to_string(),
                password: Zeroizing::new(b"pw".to_vec()),
            },
            &peer(),
            now,
        );
        result.unwrap();
        state
    }

    fn sign(
        state: &mut AgentState,
        fx: &Fixture,
        domain: &str,
        step_up: Option<&[u8]>,
        now: Instant,
    ) -> Result<Value, WalletRefusal> {
        state
            .handle(
                Request::Sign {
                    domain: domain.to_owned(),
                    payload: b"payload".to_vec(),
                    fingerprint: fx.fingerprint.clone(),
                    step_up_password: step_up.map(|pw| Zeroizing::new(pw.to_vec())),
                },
                &peer(),
                now,
            )
            .0
    }

    #[test]
    fn the_agent_signs_the_domain_framed_bytes_and_the_signature_verifies() {
        let fx = fixture(b"pw");
        let now = Instant::now();
        let mut state = unlocked(&fx, now);
        let result = sign(&mut state, &fx, HTTP_REQUEST_DOMAIN, None, now).unwrap();
        let bytes = B64.decode(result["signature"].as_str().unwrap()).unwrap();
        let signature = lillux::crypto::Signature::from_slice(&bytes).unwrap();
        lillux::crypto::verify_ed25519(
            &fx.key.verifying_key(),
            &frame(HTTP_REQUEST_DOMAIN, b"payload").unwrap(),
            &signature,
        )
        .unwrap();
    }

    #[test]
    fn an_unknown_domain_is_refused_and_a_locked_wallet_refuses_to_sign() {
        let fx = fixture(b"pw");
        let now = Instant::now();
        let mut state = unlocked(&fx, now);
        assert_eq!(
            sign(&mut state, &fx, "a-domain-nobody-knows", None, now)
                .unwrap_err()
                .code(),
            "wallet_domain_unknown"
        );
        state.handle(Request::Lock, &peer(), now);
        assert_eq!(
            sign(&mut state, &fx, HTTP_REQUEST_DOMAIN, None, now)
                .unwrap_err()
                .code(),
            WALLET_LOCKED
        );
        assert!(!state.is_unlocked());
    }

    #[test]
    fn step_up_domains_ask_for_the_password_again_even_while_unlocked() {
        let fx = fixture(b"pw");
        let now = Instant::now();
        let mut state = unlocked(&fx, now);
        assert_eq!(
            sign(&mut state, &fx, KEY_LINK_DOMAIN, None, now)
                .unwrap_err()
                .code(),
            WALLET_STEP_UP_REQUIRED
        );
        assert_eq!(
            sign(&mut state, &fx, KEY_LINK_DOMAIN, Some(b"wrong"), now)
                .unwrap_err()
                .code(),
            WALLET_PASSWORD_WRONG
        );
        sign(&mut state, &fx, KEY_LINK_DOMAIN, Some(b"pw"), now).unwrap();
    }

    #[test]
    fn every_domain_the_agent_signs_under_is_step_up_unless_classified_otherwise() {
        let fx = fixture(b"pw");
        let now = Instant::now();
        let mut state = unlocked(&fx, now);
        for (domain, framing) in SIGNING_DOMAINS {
            if *framing == Framing::ContentDigest {
                // Item hashes: the payload must be a content hash.
                let digest = lillux::sha256_hex(b"item");
                let refused = state
                    .handle(
                        Request::Sign {
                            domain: (*domain).to_owned(),
                            payload: digest.into_bytes(),
                            fingerprint: fx.fingerprint.clone(),
                            step_up_password: None,
                        },
                        &peer(),
                        now,
                    )
                    .0
                    .unwrap_err();
                assert_eq!(refused.code(), WALLET_STEP_UP_REQUIRED, "{domain}");
                continue;
            }
            let without_password = sign(&mut state, &fx, domain, None, now);
            if NOT_STEP_UP.contains(domain) {
                without_password.unwrap();
            } else {
                assert_eq!(
                    without_password.unwrap_err().code(),
                    WALLET_STEP_UP_REQUIRED,
                    "{domain}"
                );
            }
        }
    }

    #[test]
    fn an_item_batch_takes_one_step_up_and_journals_every_digest() {
        let fx = fixture(b"pw");
        let now = Instant::now();
        let mut state = unlocked(&fx, now);
        let digests: Vec<String> = (0..3).map(|n| lillux::sha256_hex(&[n])).collect();
        let request = |digests: Vec<String>, password: Option<&[u8]>| Request::SignItems {
            digests,
            fingerprint: fx.fingerprint.clone(),
            step_up_password: password.map(|pw| Zeroizing::new(pw.to_vec())),
        };
        let (without, _) = state.handle(request(digests.clone(), None), &peer(), now);
        assert_eq!(without.unwrap_err().code(), WALLET_STEP_UP_REQUIRED);
        let (signed, _) = state.handle(request(digests.clone(), Some(b"pw")), &peer(), now);
        let signed = signed.unwrap();
        let signatures = signed["signatures"].as_array().unwrap();
        assert_eq!(signatures.len(), 3);
        for (digest, signature) in digests.iter().zip(signatures) {
            let bytes = B64.decode(signature.as_str().unwrap()).unwrap();
            let signature = lillux::crypto::Signature::from_slice(&bytes).unwrap();
            // The signed bytes are the content-hash text itself.
            lillux::crypto::verify_ed25519(&fx.key.verifying_key(), digest.as_bytes(), &signature)
                .unwrap();
        }
        let (status, _) = state.handle(Request::Status, &peer(), now);
        let journalled: Vec<String> = status.unwrap()["recent_signatures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["payload_digest"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(journalled, digests);
        // One malformed digest refuses the whole batch before anything signs.
        let mut mixed = digests.clone();
        mixed.push("NOT-A-DIGEST".to_owned());
        let (refused, _) = state.handle(request(mixed, Some(b"pw")), &peer(), now);
        assert_eq!(refused.unwrap_err().code(), "agent_item_payload_malformed");
    }

    #[test]
    fn five_wrong_passwords_in_a_row_lock_the_wallet() {
        let fx = fixture(b"pw");
        let now = Instant::now();
        let mut state = unlocked(&fx, now);
        for _ in 0..4 {
            assert_eq!(
                sign(&mut state, &fx, KEY_LINK_DOMAIN, Some(b"wrong"), now)
                    .unwrap_err()
                    .code(),
                WALLET_PASSWORD_WRONG
            );
        }
        assert_eq!(
            sign(&mut state, &fx, KEY_LINK_DOMAIN, Some(b"wrong"), now)
                .unwrap_err()
                .code(),
            WALLET_LOCKED
        );
        assert!(!state.is_unlocked());
    }

    #[test]
    fn the_wallet_locks_after_the_idle_period_and_activity_extends_it() {
        let fx = fixture(b"pw");
        let start = Instant::now();
        let mut state = unlocked(&fx, start);
        let almost = start + DEFAULT_IDLE - Duration::from_secs(1);
        sign(&mut state, &fx, HTTP_REQUEST_DOMAIN, None, almost).unwrap();
        // A signature at `almost` moved the idle clock, so the original idle
        // deadline passes without a lock.
        assert_eq!(
            state.tick(start + DEFAULT_IDLE + Duration::from_secs(1)),
            None
        );
        assert!(state.is_unlocked());
        let later = almost + DEFAULT_IDLE;
        assert_eq!(state.tick(later), Some("idle"));
        assert!(!state.is_unlocked());
    }

    #[test]
    fn the_wallet_locks_at_the_absolute_lifetime_however_busy_it_is() {
        let fx = fixture(b"pw");
        let start = Instant::now();
        let mut state = unlocked(&fx, start);
        let mut now = start;
        // Keep it busy every 20 minutes until just before the limit.
        while now + Duration::from_secs(20 * 60) < start + DEFAULT_ABSOLUTE {
            now += Duration::from_secs(20 * 60);
            sign(&mut state, &fx, HTTP_REQUEST_DOMAIN, None, now).unwrap();
        }
        assert!(state.is_unlocked());
        assert_eq!(state.tick(start + DEFAULT_ABSOLUTE), Some("absolute"));
        assert!(!state.is_unlocked());
    }

    #[test]
    fn a_config_sets_both_lifetimes_and_never_is_not_one() {
        let config = AgentConfig::from_json(r#"{"idle_minutes": 5, "absolute_hours": 2}"#).unwrap();
        assert_eq!(config.idle, Duration::from_secs(300));
        assert_eq!(config.absolute, Duration::from_secs(7200));
        assert_eq!(
            AgentConfig::from_json("{}").unwrap(),
            AgentConfig::default()
        );
        for refused in [
            r#"{"idle_minutes": 0}"#,
            r#"{"absolute_hours": -1}"#,
            r#"{"idle_minutes": "never"}"#,
            r#"{"idle_minutes": 600, "absolute_hours": 1}"#,
            r#"{"other": 1}"#,
        ] {
            assert!(AgentConfig::from_json(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_journal_keeps_time_process_domain_and_a_digest_and_never_the_payload() {
        let fx = fixture(b"pw");
        let now = Instant::now();
        let mut state = unlocked(&fx, now);
        sign(&mut state, &fx, HTTP_REQUEST_DOMAIN, None, now).unwrap();
        let (status, _) = state.handle(Request::Status, &peer(), now);
        let status = status.unwrap();
        let entry = &status["recent_signatures"][0];
        assert_eq!(entry["pid"], 4242);
        assert_eq!(entry["executable"], "/usr/bin/ryeos");
        assert_eq!(entry["domain"], HTTP_REQUEST_DOMAIN);
        assert_eq!(entry["payload_digest"], lillux::sha256_hex(b"payload"));
        let rendered = status.to_string();
        assert!(!rendered.contains("payload\""), "{rendered}");
        let mut fields: Vec<&str> = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            ["at", "domain", "executable", "payload_digest", "pid"]
        );
        assert_eq!(status["hardening"]["core_dumps_disabled"], true);
        assert!(status["hardening"]["keys_held"].as_u64() == Some(1));
    }

    #[test]
    fn list_names_fingerprints_and_roles_and_logout_locks_and_exits() {
        let fx = fixture(b"pw");
        let now = Instant::now();
        let mut state = unlocked(&fx, now);
        let (listed, _) = state.handle(Request::List, &peer(), now);
        let listed = listed.unwrap();
        assert_eq!(listed["keys"][0]["fingerprint"], fx.fingerprint);
        assert_eq!(listed["keys"][0]["role"], "operator");
        assert_eq!(state.held[0].key_path, fx.path);
        let (_, outcome) = state.handle(Request::Logout, &peer(), now);
        assert_eq!(outcome, Outcome::Exit);
        assert!(!state.is_unlocked());
    }

    struct Typed(&'static [u8]);
    impl PasswordPrompt for Typed {
        fn password(&self, _purpose: &str) -> Result<Zeroizing<Vec<u8>>, WalletRefusal> {
            Ok(Zeroizing::new(self.0.to_vec()))
        }
    }

    #[test]
    fn the_resolver_signs_through_a_running_agent_and_asks_the_password_for_step_up() {
        use ryeos_client_transport::wallet::resolver::PersonSigner;

        let fx = fixture(b"pw");
        let dir = tempfile::Builder::new()
            .prefix("w")
            .tempdir_in("/tmp")
            .unwrap();
        let socket = dir.path().join("a").join("agent.sock");
        let listener = AgentListener::bind_at(&socket, lillux::effective_uid().unwrap()).unwrap();
        let mut state = unlocked(&fx, Instant::now());
        let served = std::thread::spawn(move || {
            while let Ok(Accepted::Connection(mut connection)) =
                listener.accept_timeout(Duration::from_secs(2))
            {
                serve_connection(&mut state, &mut connection, Instant::now());
            }
            state
        });
        let signer =
            PersonSigner::resolve_with_socket(&fx.path, Box::new(Typed(b"pw")), Some(&socket))
                .unwrap();
        assert!(signer.uses_agent());
        // A routine domain signs with no password.
        let routine = signer
            .sign_in_domain(HTTP_REQUEST_DOMAIN, b"payload")
            .unwrap();
        lillux::crypto::verify_ed25519(
            &fx.key.verifying_key(),
            &frame(HTTP_REQUEST_DOMAIN, b"payload").unwrap(),
            &routine,
        )
        .unwrap();
        // A step-up domain is refused by the agent, the resolver asks, and the
        // retried request carries the password.
        let stepped = signer.sign_in_domain(KEY_LINK_DOMAIN, b"payload").unwrap();
        lillux::crypto::verify_ed25519(
            &fx.key.verifying_key(),
            &frame(KEY_LINK_DOMAIN, b"payload").unwrap(),
            &stepped,
        )
        .unwrap();
        let state = served.join().unwrap();
        let (status, _) = {
            let mut state = state;
            state.handle(Request::Status, &peer(), Instant::now())
        };
        let status = status.unwrap();
        let domains: Vec<&str> = status["recent_signatures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["domain"].as_str().unwrap())
            .collect();
        assert_eq!(domains, [HTTP_REQUEST_DOMAIN, KEY_LINK_DOMAIN]);
    }

    #[test]
    fn a_wrong_unlock_password_is_typed_and_nothing_is_held() {
        let fx = fixture(b"pw");
        let now = Instant::now();
        let mut state = AgentState::new(AgentConfig::default(), hardening(), now);
        let (result, _) = state.handle(
            Request::Unlock {
                key_path: fx.path.display().to_string(),
                password: Zeroizing::new(b"nope".to_vec()),
            },
            &peer(),
            now,
        );
        assert_eq!(result.unwrap_err().code(), WALLET_PASSWORD_WRONG);
        assert!(!state.is_unlocked());
    }
}
