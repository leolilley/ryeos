//! Signed proof that the process on the far end of the control socket is the
//! node's own daemon.
//!
//! The daemon clears its dumpable flag at start, so an unprivileged process of
//! the same account cannot read `/proc/<daemon pid>/exe`. A client therefore
//! cannot digest the daemon's image from outside. Instead it pins the peer
//! with a pidfd, sends a fresh random challenge, and the daemon answers with a
//! node-key signature over a body it builds entirely itself: the challenge,
//! its own pid, the pid and uid the kernel reports for the connecting client,
//! the node fingerprint and the SHA-256 of its own executable image. The
//! signature is transient and never stored.
//!
//! A daemon that holds no usable node signing key (it has not published its
//! application yet, or its start failed) answers `locked` without a
//! signature. That proves nothing about the process, so only a caller that
//! can compare the pinned incarnation with the daemon's own lifecycle marker
//! may accept it, and only to stop it.

use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use lillux::PeerCredentials;
use lillux::PeerPinMechanism;
use lillux::crypto::{KeySignature, PublicKey, Signer, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The control-socket method that answers a challenge.
pub const IDENTITY_PROOF_METHOD: &str = "lifecycle.identity_proof";

/// Exact length of a challenge, in bytes.
pub const CHALLENGE_BYTES: usize = 32;

/// Largest response frame a prover reads. The honest response is a few hundred
/// bytes.
const MAX_RESPONSE_BYTES: u32 = 64 * 1024;

pub const CODE_WRONG_KEY: &str = "daemon_identity_wrong_key";
pub const CODE_WRONG_PEER: &str = "daemon_identity_wrong_peer";
pub const CODE_STALE_PID: &str = "daemon_identity_stale_pid";
pub const CODE_CHALLENGE_LENGTH: &str = "daemon_identity_challenge_length";
pub const CODE_MALFORMED: &str = "daemon_identity_malformed";
pub const CODE_PARAMS_INVALID: &str = "daemon_identity_params_invalid";
pub const CODE_PROOF_UNAVAILABLE: &str = "daemon_identity_proof_unavailable";
pub const CODE_LOCKED_MISMATCH: &str = "daemon_identity_locked_mismatch";

/// The facts a daemon signs. Every field is built by the daemon; none is taken
/// from the request except the challenge it echoes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityProofBody {
    /// The challenge, lower-case hex.
    pub challenge: String,
    pub daemon_pid: u32,
    pub client_pid: u32,
    pub client_uid: u32,
    pub node_fingerprint: String,
    pub executable_sha256: String,
}

impl IdentityProofBody {
    /// The text the node key signs: the digest of
    /// `"<DOMAIN>\n" + canonical body`, as every framed signature is.
    fn signing_text(&self) -> anyhow::Result<String> {
        let canonical = lillux::canonical_json(&serde_json::to_value(self)?)?;
        let framed = format!(
            "{}\n{canonical}",
            lillux::signature::domains::DAEMON_IDENTITY_PROOF_DOMAIN
        );
        Ok(lillux::sha256_hex(framed.as_bytes()))
    }
}

/// The daemon's answer to `lifecycle.identity_proof`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum IdentityProofResponse {
    /// The body and its standard-base64 node-key signature.
    Proven {
        proof: IdentityProofBody,
        signature: String,
    },
    /// The daemon holds no usable node signing key and cannot sign.
    Locked,
}

/// A daemon-side refusal of the request itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofRefusal {
    pub code: &'static str,
    pub message: String,
}

/// A challenge's wire form: lower-case hex.
pub fn encode_challenge(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(bytes)
}

/// Validate the request parameters: exactly one field, `challenge`, a hex
/// string of exactly [`CHALLENGE_BYTES`] bytes.
pub fn parse_challenge(params: &Value) -> Result<[u8; CHALLENGE_BYTES], ProofRefusal> {
    let invalid = |message: &str| ProofRefusal {
        code: CODE_PARAMS_INVALID,
        message: message.to_owned(),
    };
    let object = params
        .as_object()
        .ok_or_else(|| invalid("params must be an object holding only `challenge`"))?;
    if object.len() != 1 {
        return Err(invalid("params must hold only `challenge`"));
    }
    let text = object
        .get("challenge")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("params must hold only `challenge`, a hex string"))?;
    if !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("`challenge` must be hex"));
    }
    let length_refusal = || ProofRefusal {
        code: CODE_CHALLENGE_LENGTH,
        message: format!("`challenge` must be exactly {CHALLENGE_BYTES} bytes"),
    };
    if text.len() != CHALLENGE_BYTES * 2 {
        return Err(length_refusal());
    }
    let decoded = hex::decode(text).map_err(|_| length_refusal())?;
    <[u8; CHALLENGE_BYTES]>::try_from(decoded.as_slice()).map_err(|_| length_refusal())
}

/// Build the daemon's answer. `signer` is `None` while the node signing key is
/// unavailable. `executable_sha256` is read only when a proof is signed.
pub fn answer_identity_proof(
    params: &Value,
    client: PeerCredentials,
    daemon_pid: u32,
    signer: Option<&ryeos_node_runtime::identity::NodeIdentity>,
    executable_sha256: impl FnOnce() -> anyhow::Result<String>,
) -> Result<IdentityProofResponse, ProofRefusal> {
    let challenge = parse_challenge(params)?;
    let Some(signer) = signer else {
        return Ok(IdentityProofResponse::Locked);
    };
    let unavailable = |error: anyhow::Error| ProofRefusal {
        code: CODE_PROOF_UNAVAILABLE,
        message: format!("cannot build the identity proof: {error:#}"),
    };
    let proof = IdentityProofBody {
        challenge: hex::encode(challenge),
        daemon_pid,
        client_pid: client.pid,
        client_uid: client.uid,
        node_fingerprint: signer.fingerprint().to_owned(),
        executable_sha256: executable_sha256().map_err(unavailable)?,
    };
    let text = proof.signing_text().map_err(unavailable)?;
    let signature = signer.signing_key().sign(text.as_bytes());
    Ok(IdentityProofResponse::Proven {
        proof,
        signature: base64_encode(&signature.to_bytes()),
    })
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// What a verified exchange established about the pinned daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DaemonIdentity {
    /// The node key signed this executable digest for this exact challenge,
    /// pinned pid and client.
    Proven {
        executable_sha256: String,
        mechanism: PeerPinMechanism,
    },
    /// The daemon could not sign. Nothing about its image is known.
    UnprovenLocked { mechanism: PeerPinMechanism },
}

impl DaemonIdentity {
    pub fn mechanism(&self) -> PeerPinMechanism {
        match self {
            Self::Proven { mechanism, .. } | Self::UnprovenLocked { mechanism } => *mechanism,
        }
    }
}

/// Why a daemon's identity could not be established.
#[derive(Debug)]
pub enum DaemonIdentityError {
    /// The signature does not verify under the node's public identity, or the
    /// proof names another node.
    WrongKey,
    /// The proof names another client pid or uid, or answers another
    /// challenge.
    WrongPeer(String),
    /// The proof's daemon pid is not the pid pinned for this connection.
    StalePid { proof: u32, pinned: u32 },
    /// The daemon refused the challenge's length.
    ChallengeLength(String),
    /// The daemon refused the request, or its response is not a proof.
    Malformed(String),
    /// The exchange failed before a response arrived.
    Transport(anyhow::Error),
}

impl DaemonIdentityError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::WrongKey => CODE_WRONG_KEY,
            Self::WrongPeer(_) => CODE_WRONG_PEER,
            Self::StalePid { .. } => CODE_STALE_PID,
            Self::ChallengeLength(_) => CODE_CHALLENGE_LENGTH,
            Self::Malformed(_) => CODE_MALFORMED,
            Self::Transport(_) => "daemon_identity_transport",
        }
    }
}

impl std::fmt::Display for DaemonIdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: ", self.code())?;
        match self {
            Self::WrongKey => f.write_str("the proof is not signed by this node's key"),
            Self::WrongPeer(detail) => f.write_str(detail),
            Self::StalePid { proof, pinned } => write!(
                f,
                "the proof names daemon pid {proof} but pid {pinned} is pinned"
            ),
            Self::ChallengeLength(detail) | Self::Malformed(detail) => f.write_str(detail),
            Self::Transport(error) => write!(f, "{error:#}"),
        }
    }
}

impl std::error::Error for DaemonIdentityError {}

/// The node's public identity, as the app root holds it.
pub struct NodePublicIdentity {
    pub fingerprint: String,
    pub key: VerifyingKey,
}

impl NodePublicIdentity {
    /// Read and self-verify `<app root>/.ryeos/node/identity/public-identity.json`.
    pub fn load(app_root: &Path) -> anyhow::Result<Self> {
        let path = app_root
            .join(ryeos_engine::AI_DIR)
            .join("node/identity/public-identity.json");
        let document = ryeos_node_runtime::identity::NodeIdentity::load_public_identity(&path)?;
        let (fingerprint, key) = document.verified_key()?;
        Ok(Self { fingerprint, key })
    }
}

/// Check a response against everything the client knows. `pinned_pid` is the
/// pid the pidfd names; `own` is this process's pid and uid.
pub fn verify_identity_proof(
    response: IdentityProofResponse,
    challenge: &[u8; CHALLENGE_BYTES],
    pinned_pid: u32,
    mechanism: PeerPinMechanism,
    own: PeerCredentials,
    node: &NodePublicIdentity,
) -> Result<DaemonIdentity, DaemonIdentityError> {
    let (proof, signature) = match response {
        IdentityProofResponse::Locked => {
            return Ok(DaemonIdentity::UnprovenLocked { mechanism });
        }
        IdentityProofResponse::Proven { proof, signature } => (proof, signature),
    };
    let text = proof
        .signing_text()
        .map_err(|error| DaemonIdentityError::Malformed(format!("{error:#}")))?;
    let signature = KeySignature::from_base64(&signature)
        .map_err(|_| DaemonIdentityError::Malformed("the proof signature is malformed".into()))?;
    let public = PublicKey::from_ed25519(node.key).map_err(|_| DaemonIdentityError::WrongKey)?;
    public
        .verify(text.as_bytes(), &signature)
        .map_err(|_| DaemonIdentityError::WrongKey)?;
    if proof.node_fingerprint != node.fingerprint {
        return Err(DaemonIdentityError::WrongKey);
    }
    if proof.challenge != hex::encode(challenge) {
        return Err(DaemonIdentityError::WrongPeer(
            "the proof answers another challenge".into(),
        ));
    }
    if proof.daemon_pid != pinned_pid {
        return Err(DaemonIdentityError::StalePid {
            proof: proof.daemon_pid,
            pinned: pinned_pid,
        });
    }
    if proof.client_pid != own.pid || proof.client_uid != own.uid {
        return Err(DaemonIdentityError::WrongPeer(format!(
            "the proof names client pid {} uid {} but this process is pid {} uid {}",
            proof.client_pid, proof.client_uid, own.pid, own.uid
        )));
    }
    Ok(DaemonIdentity::Proven {
        executable_sha256: proof.executable_sha256,
        mechanism,
    })
}

/// A daemon pinned on one connection together with what it proved.
pub struct ProvenDaemon {
    pub peer: lillux::local_ipc::AuthenticatedUnixPeer,
    pub identity: DaemonIdentity,
}

/// On `stream`, pin the peer and run one challenge exchange against the
/// node's public identity in `app_root`. The pin and the exchange share the
/// connection, so the proof is about the process that holds this socket.
pub fn prove_connected_daemon(
    stream: &mut lillux::LocalDuplexStream,
    app_root: &Path,
    timeout: Duration,
) -> Result<ProvenDaemon, DaemonIdentityError> {
    let transport = DaemonIdentityError::Transport;
    let peer = stream
        .authenticated_peer_with_fallback()
        .map_err(transport)?;
    let pinned_pid =
        u32::try_from(peer.pid()).map_err(|error| transport_error(error, "daemon peer pid"))?;
    let node = NodePublicIdentity::load(app_root).map_err(DaemonIdentityError::Transport)?;
    let mut challenge = [0u8; CHALLENGE_BYTES];
    lillux::crypto::fill_random_bytes(&mut challenge).map_err(DaemonIdentityError::Transport)?;

    let request = json!({
        "request_id": 1,
        "method": IDENTITY_PROOF_METHOD,
        "params": { "challenge": hex::encode(challenge) },
    });
    let encoded = rmp_serde::to_vec_named(&request)
        .map_err(|error| transport_error(error, "encode identity request"))?;
    let deadline = lillux::time::MonotonicDeadline::after(timeout);
    let frame = {
        let mut channel = stream.with_deadline(deadline);
        write_frame(&mut channel, &encoded).map_err(DaemonIdentityError::Transport)?;
        read_frame(&mut channel).map_err(DaemonIdentityError::Transport)?
    };

    let response = decode_response(&frame)?;
    if peer.has_exited().map_err(DaemonIdentityError::Transport)? {
        return Err(DaemonIdentityError::Transport(anyhow::anyhow!(
            "the pinned daemon exited during the identity exchange"
        )));
    }
    let identity = verify_identity_proof(
        response,
        &challenge,
        pinned_pid,
        peer.mechanism(),
        lillux::current_process_credentials(),
        &node,
    )?;
    Ok(ProvenDaemon { peer, identity })
}

fn transport_error(error: impl std::fmt::Display, what: &str) -> DaemonIdentityError {
    DaemonIdentityError::Transport(anyhow::anyhow!("{what}: {error}"))
}

#[derive(Debug, Deserialize)]
struct WireResponse {
    result: Option<Value>,
    error: Option<WireError>,
}

#[derive(Debug, Deserialize)]
struct WireError {
    code: String,
    message: String,
}

fn decode_response(frame: &[u8]) -> Result<IdentityProofResponse, DaemonIdentityError> {
    let wire: WireResponse = rmp_serde::from_slice(frame)
        .map_err(|error| DaemonIdentityError::Malformed(format!("decode response: {error}")))?;
    if let Some(error) = wire.error {
        return Err(if error.code == CODE_CHALLENGE_LENGTH {
            DaemonIdentityError::ChallengeLength(error.message)
        } else {
            DaemonIdentityError::Malformed(format!(
                "the daemon refused the request: {}: {}",
                error.code, error.message
            ))
        });
    }
    let result = wire.result.ok_or_else(|| {
        DaemonIdentityError::Malformed("the response carries neither result nor error".into())
    })?;
    serde_json::from_value(result)
        .map_err(|error| DaemonIdentityError::Malformed(format!("not an identity proof: {error}")))
}

fn write_frame(stream: &mut impl Write, payload: &[u8]) -> anyhow::Result<()> {
    let length = u32::try_from(payload.len())?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()?;
    Ok(())
}

fn read_frame(stream: &mut impl Read) -> anyhow::Result<Vec<u8>> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length);
    anyhow::ensure!(
        length <= MAX_RESPONSE_BYTES,
        "identity response frame of {length} bytes exceeds {MAX_RESPONSE_BYTES}"
    );
    let mut payload = vec![0u8; length as usize];
    stream.read_exact(&mut payload)?;
    Ok(payload)
}

/// A locked daemon proved nothing, so its pinned incarnation must be the one
/// the lifecycle marker recorded at start: same boot, pid namespace, pid and
/// start time. Returns the refusal otherwise.
pub fn require_recorded_incarnation(
    peer: &lillux::local_ipc::AuthenticatedUnixPeer,
    state_dir: &Path,
) -> anyhow::Result<()> {
    let marker = crate::lifecycle_marker::read(state_dir);
    let Some(crate::lifecycle_marker::LifecycleMarker::Running { identity, .. }) = marker else {
        anyhow::bail!(
            "{CODE_LOCKED_MISMATCH}: the locked daemon has no running lifecycle marker to match"
        );
    };
    if !peer.matches_recorded_incarnation(&identity)? {
        anyhow::bail!(
            "{CODE_LOCKED_MISMATCH}: the pinned process is not the incarnation the daemon recorded at start"
        );
    }
    Ok(())
}

/// The policy for an upgrade observation: only a proven daemon whose image
/// digest is `expected_sha256`.
pub fn require_proven_digest(
    identity: &DaemonIdentity,
    expected_sha256: &str,
) -> anyhow::Result<()> {
    match identity {
        DaemonIdentity::UnprovenLocked { .. } => {
            anyhow::bail!("running daemon cannot prove its identity: it is locked")
        }
        DaemonIdentity::Proven {
            executable_sha256, ..
        } if executable_sha256 == expected_sha256 => Ok(()),
        DaemonIdentity::Proven { .. } => {
            anyhow::bail!("running daemon is not the exact restored installation generation")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_node_runtime::identity::NodeIdentity;

    fn identity(seed: &str) -> (tempfile::TempDir, NodeIdentity) {
        let dir = tempfile::tempdir().unwrap();
        let node = NodeIdentity::create(&dir.path().join(format!("{seed}.pem"))).unwrap();
        (dir, node)
    }

    fn public_of(node: &NodeIdentity) -> NodePublicIdentity {
        NodePublicIdentity {
            fingerprint: node.fingerprint().to_owned(),
            key: *node.verifying_key(),
        }
    }

    const CLIENT: PeerCredentials = PeerCredentials {
        pid: 4100,
        uid: 1000,
    };
    const DAEMON_PID: u32 = 4200;
    const MECHANISM: PeerPinMechanism = PeerPinMechanism::PeerPidfd;

    fn challenge() -> [u8; CHALLENGE_BYTES] {
        [7u8; CHALLENGE_BYTES]
    }

    fn proof_for(
        node: &NodeIdentity,
        client: PeerCredentials,
        daemon_pid: u32,
        challenge: [u8; CHALLENGE_BYTES],
    ) -> IdentityProofResponse {
        answer_identity_proof(
            &json!({ "challenge": hex::encode(challenge) }),
            client,
            daemon_pid,
            Some(node),
            || Ok("ab".repeat(32)),
        )
        .unwrap()
    }

    #[test]
    fn honest_proof_verifies_and_reports_the_digest() {
        let (_dir, node) = identity("honest");
        let response = proof_for(&node, CLIENT, DAEMON_PID, challenge());
        let verified = verify_identity_proof(
            response,
            &challenge(),
            DAEMON_PID,
            MECHANISM,
            CLIENT,
            &public_of(&node),
        )
        .unwrap();
        assert_eq!(
            verified,
            DaemonIdentity::Proven {
                executable_sha256: "ab".repeat(32),
                mechanism: MECHANISM
            }
        );
    }

    #[test]
    fn challenge_of_31_and_33_bytes_is_refused_by_length() {
        for length in [31usize, 33] {
            let refusal = parse_challenge(&json!({ "challenge": hex::encode(vec![1u8; length]) }))
                .unwrap_err();
            assert_eq!(refusal.code, CODE_CHALLENGE_LENGTH, "{length} bytes");
        }
        let (_dir, node) = identity("length");
        let refusal = answer_identity_proof(
            &json!({ "challenge": hex::encode([1u8; 31]) }),
            CLIENT,
            DAEMON_PID,
            Some(&node),
            || panic!("a refused request must not read the image"),
        )
        .unwrap_err();
        assert_eq!(refusal.code, CODE_CHALLENGE_LENGTH);
        parse_challenge(&json!({ "challenge": hex::encode([1u8; 32]) })).unwrap();
    }

    #[test]
    fn extra_or_missing_fields_are_refused() {
        let good = hex::encode([1u8; 32]);
        for params in [
            json!({ "challenge": good, "client_pid": 1 }),
            json!({}),
            json!({ "other": good }),
            json!(null),
            json!({ "challenge": 7 }),
            json!({ "challenge": "zz" }),
        ] {
            assert_eq!(
                parse_challenge(&params).unwrap_err().code,
                CODE_PARAMS_INVALID,
                "{params}"
            );
        }
    }

    #[test]
    fn proof_under_another_key_is_refused() {
        let (_a, real) = identity("real");
        let (_b, other) = identity("other");
        let response = proof_for(&other, CLIENT, DAEMON_PID, challenge());
        let error = verify_identity_proof(
            response,
            &challenge(),
            DAEMON_PID,
            MECHANISM,
            CLIENT,
            &public_of(&real),
        )
        .unwrap_err();
        assert_eq!(error.code(), CODE_WRONG_KEY);
    }

    #[test]
    fn tampered_body_is_refused_as_wrong_key() {
        let (_dir, node) = identity("tamper");
        let IdentityProofResponse::Proven {
            mut proof,
            signature,
        } = proof_for(&node, CLIENT, DAEMON_PID, challenge())
        else {
            panic!("expected a proof");
        };
        proof.executable_sha256 = "cd".repeat(32);
        let error = verify_identity_proof(
            IdentityProofResponse::Proven { proof, signature },
            &challenge(),
            DAEMON_PID,
            MECHANISM,
            CLIENT,
            &public_of(&node),
        )
        .unwrap_err();
        assert_eq!(error.code(), CODE_WRONG_KEY);
    }

    #[test]
    fn proof_naming_another_client_pid_or_uid_is_refused() {
        let (_dir, node) = identity("peer");
        for named in [
            PeerCredentials {
                pid: CLIENT.pid + 1,
                uid: CLIENT.uid,
            },
            PeerCredentials {
                pid: CLIENT.pid,
                uid: CLIENT.uid + 1,
            },
        ] {
            let error = verify_identity_proof(
                proof_for(&node, named, DAEMON_PID, challenge()),
                &challenge(),
                DAEMON_PID,
                MECHANISM,
                CLIENT,
                &public_of(&node),
            )
            .unwrap_err();
            assert_eq!(error.code(), CODE_WRONG_PEER);
        }
    }

    #[test]
    fn proof_for_another_daemon_pid_is_stale() {
        let (_dir, node) = identity("stale");
        let error = verify_identity_proof(
            proof_for(&node, CLIENT, DAEMON_PID + 1, challenge()),
            &challenge(),
            DAEMON_PID,
            MECHANISM,
            CLIENT,
            &public_of(&node),
        )
        .unwrap_err();
        assert_eq!(error.code(), CODE_STALE_PID);
    }

    #[test]
    fn proof_echoing_another_challenge_is_refused() {
        let (_dir, node) = identity("replay");
        let error = verify_identity_proof(
            proof_for(&node, CLIENT, DAEMON_PID, [9u8; CHALLENGE_BYTES]),
            &challenge(),
            DAEMON_PID,
            MECHANISM,
            CLIENT,
            &public_of(&node),
        )
        .unwrap_err();
        assert_eq!(error.code(), CODE_WRONG_PEER);
    }

    #[test]
    fn locked_daemon_answers_unsigned_and_verifies_as_unproven() {
        let response = answer_identity_proof(
            &json!({ "challenge": hex::encode(challenge()) }),
            CLIENT,
            DAEMON_PID,
            None,
            || panic!("a locked daemon must not read the image"),
        )
        .unwrap();
        assert_eq!(response, IdentityProofResponse::Locked);
        let (_dir, node) = identity("locked");
        let verified = verify_identity_proof(
            response,
            &challenge(),
            DAEMON_PID,
            MECHANISM,
            CLIENT,
            &public_of(&node),
        )
        .unwrap();
        assert_eq!(
            verified,
            DaemonIdentity::UnprovenLocked {
                mechanism: MECHANISM
            }
        );
    }

    #[test]
    fn upgrade_observation_refuses_locked_and_a_different_digest() {
        let locked = DaemonIdentity::UnprovenLocked {
            mechanism: MECHANISM,
        };
        assert!(require_proven_digest(&locked, &"ab".repeat(32)).is_err());
        let proven = DaemonIdentity::Proven {
            executable_sha256: "ab".repeat(32),
            mechanism: MECHANISM,
        };
        require_proven_digest(&proven, &"ab".repeat(32)).unwrap();
        assert!(require_proven_digest(&proven, &"cd".repeat(32)).is_err());
    }

    /// A peer pinned over a socket pair whose other end is this process, so
    /// the pinned incarnation is exactly the running test process.
    fn pinned_self() -> (
        lillux::local_ipc::AuthenticatedUnixPeer,
        std::os::unix::net::UnixStream,
    ) {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let peer = lillux::local_ipc::authenticated_unix_peer_from_stream(&theirs).unwrap();
        (peer, ours)
    }

    fn state_dir_with_marker(
        edit: impl FnOnce(&mut lillux::process_control::ExactProcessIdentity),
    ) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        crate::lifecycle_marker::record_running(
            dir.path(),
            crate::lifecycle_marker::LaunchRoute::Direct,
        )
        .unwrap();
        let Some(crate::lifecycle_marker::LifecycleMarker::Running {
            mut identity,
            schema_version,
            started_at,
            launch_route,
            pending_latched_drain,
            carrier_incarnation,
        }) = crate::lifecycle_marker::read(dir.path())
        else {
            panic!("the recorded marker must be a running marker");
        };
        edit(&mut identity);
        let edited = crate::lifecycle_marker::LifecycleMarker::Running {
            schema_version,
            identity,
            started_at,
            launch_route,
            pending_latched_drain,
            carrier_incarnation,
        };
        std::fs::write(
            dir.path().join("lifecycle.json"),
            serde_json::to_vec(&edited).unwrap(),
        )
        .unwrap();
        dir
    }

    #[test]
    fn locked_daemon_matching_its_recorded_incarnation_is_accepted() {
        let (peer, _other_end) = pinned_self();
        let state = state_dir_with_marker(|_| {});
        require_recorded_incarnation(&peer, state.path()).unwrap();
    }

    #[test]
    fn locked_daemon_not_matching_its_recorded_incarnation_is_refused() {
        type Edit = fn(&mut lillux::process_control::ExactProcessIdentity);
        let edits: [(&str, Edit); 4] = [
            ("pid", |identity| {
                identity.target_pid = identity.target_pid.wrapping_add(1)
            }),
            ("start time", |identity| {
                identity.target_start_time_ticks += 1
            }),
            ("boot", |identity| identity.boot_id = "other-boot".into()),
            ("pid namespace", |identity| {
                identity.pid_namespace = "pid:[1]".into()
            }),
        ];
        for (what, edit) in edits {
            let (peer, _other_end) = pinned_self();
            let state = state_dir_with_marker(edit);
            let error = require_recorded_incarnation(&peer, state.path()).unwrap_err();
            assert!(
                error.to_string().contains(CODE_LOCKED_MISMATCH),
                "a different {what} must be a locked mismatch: {error}"
            );
        }
    }

    #[test]
    fn locked_daemon_without_a_running_marker_is_refused() {
        let (peer, _other_end) = pinned_self();
        let empty = tempfile::tempdir().unwrap();
        let error = require_recorded_incarnation(&peer, empty.path()).unwrap_err();
        assert!(error.to_string().contains(CODE_LOCKED_MISMATCH), "{error}");
    }

    #[test]
    fn malformed_and_refused_responses_are_typed() {
        let length = rmp_serde::to_vec_named(&json!({
            "request_id": 1,
            "error": { "code": CODE_CHALLENGE_LENGTH, "message": "short" }
        }))
        .unwrap();
        assert_eq!(
            decode_response(&length).unwrap_err().code(),
            CODE_CHALLENGE_LENGTH
        );
        let empty = rmp_serde::to_vec_named(&json!({ "request_id": 1 })).unwrap();
        assert_eq!(decode_response(&empty).unwrap_err().code(), CODE_MALFORMED);
        let wrong = rmp_serde::to_vec_named(&json!({
            "request_id": 1,
            "result": { "state": "proven", "extra": 1 }
        }))
        .unwrap();
        assert_eq!(decode_response(&wrong).unwrap_err().code(), CODE_MALFORMED);
    }
}
