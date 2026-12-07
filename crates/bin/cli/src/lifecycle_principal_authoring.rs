//! `ryeos trust principal {add-key,retire-key,revoke-key}`: author the next
//! event of a principal record.
//!
//! Each verb reads a principal record file (`--record`), appends one signed
//! event and writes the extended record to `--out`. Nothing here touches node
//! state: the operator applies the result with `ryeos trust principal pin`.
//!
//! Every signature is made through the wallet (the agent when it holds the
//! key), under the principal-event domain, which is step-up: the password is
//! asked again for each signature, with a prompt that names the principal, the
//! event and the keys it involves. No verb reads a key file itself.
//!
//! An `add_key` carries two signatures over the same event digest: the new key
//! signs first (it proves the holder chose to join), then an active key of the
//! principal signs, after seeing which key it admits. When the two keys are on
//! different devices, `add-key request` runs where the new key is and writes a
//! half-signed request, and `add-key complete` runs where the signer is.
//!
//! The engine's own checks run before the first prompt, so a request that
//! cannot verify never reaches a signature, and the extended record is
//! verified again before `--out` is written.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use clap::Parser;
use lillux::crypto::{Signature, VerifyingKey};
use ryeos_client_transport::wallet::WalletRefusal;
use ryeos_client_transport::wallet::prompt::{PasswordPrompt, TerminalPrompt};
use ryeos_engine::trust::{
    PRINCIPAL_EVENT_SCHEMA, PrincipalEventBody, PrincipalEventKind, PrincipalKeyState,
    PrincipalRecord, SignedPrincipalEvent, VerifiedPrincipalRecord,
};
use serde::{Deserialize, Serialize};

use crate::lifecycle_commands::parse_or_render_help;

/// Largest principal record or request file the verbs read.
const RECORD_MAX_BYTES: u64 = 1024 * 1024;

/// Schema tag of the half-signed `add_key` request file.
const REQUEST_SCHEMA: &str = "ryeos/principal-add-key-request/v1";

/// The mode of every file the verbs write: records and requests are public.
const PUBLIC_FILE_MODE: u32 = 0o644;

fn refusal(code: &str, detail: impl std::fmt::Display) -> anyhow::Error {
    anyhow!("{code}: {detail}")
}

/// The half-signed request `add-key request` writes: the event body and the
/// signature of the key it admits. It carries no signature of the signer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AddKeyRequest {
    schema: String,
    body: PrincipalEventBody,
    /// Base64 signature by the new key over the event digest text.
    subject_signature: String,
}

/// A key that signs principal events: its identity, and a way to sign that
/// names `summary` to the person at the prompt.
pub(crate) trait EventSigner {
    /// `fp:<hex>` of the key.
    fn fingerprint(&self) -> &str;
    /// The public key in the record's tagged form, `ed25519:<base64>`.
    fn public_b64(&self) -> &str;
    /// Sign `payload` under `domain`; the person sees `summary` first.
    fn sign(&self, summary: &str, domain: &str, payload: &[u8]) -> Result<Signature>;
}

/// A prompt that tells the person what is being signed.
struct SummaryPrompt {
    summary: String,
}

impl PasswordPrompt for SummaryPrompt {
    fn password(
        &self,
        _purpose: &str,
    ) -> std::result::Result<lillux::wallet_host::Zeroizing<Vec<u8>>, WalletRefusal> {
        TerminalPrompt.password(&self.summary)
    }
}

/// A person key file, signed with through the wallet.
struct WalletSigner {
    path: PathBuf,
    fingerprint: String,
    public: String,
}

impl WalletSigner {
    fn open(path: &Path) -> Result<Self> {
        let public = crate::person_key::public_of(path)
            .with_context(|| format!("read the key file {}", path.display()))?;
        Ok(Self {
            path: path.to_path_buf(),
            fingerprint: format!("fp:{}", public.fingerprint),
            public: tagged_public(&public.verifying_key),
        })
    }
}

impl EventSigner for WalletSigner {
    fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn public_b64(&self) -> &str {
        &self.public
    }

    fn sign(&self, summary: &str, domain: &str, payload: &[u8]) -> Result<Signature> {
        let prompt = SummaryPrompt {
            summary: format!("{} ({summary})", self.fingerprint),
        };
        let person = crate::person_key::resolve_with_prompt(&self.path, Box::new(prompt))?;
        person
            .sign_in_domain(domain, payload)
            .map_err(anyhow::Error::from)
    }
}

/// A key in the form a principal record stores: `ed25519:<base64>`.
pub(crate) fn tagged_public(key: &VerifyingKey) -> String {
    format!(
        "{}:{}",
        lillux::crypto::KeyAlgorithm::Ed25519.tag(),
        base64::engine::general_purpose::STANDARD.encode(key.to_bytes())
    )
}

/// The key a record's tagged public key text names; an untagged text is refused.
fn decode_public(encoded: &str) -> Result<VerifyingKey> {
    let tag = lillux::crypto::KeyAlgorithm::Ed25519.tag();
    let encoded = encoded
        .strip_prefix(tag)
        .and_then(|rest| rest.strip_prefix(':'))
        .ok_or_else(|| anyhow!("a public key is not tagged `{tag}:`"))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| anyhow!("a public key is not base64"))?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("a public key is not 32 bytes"))?;
    VerifyingKey::from_bytes(&array).map_err(|error| anyhow!("a public key is invalid: {error}"))
}

pub(crate) fn fingerprint_of(key: &VerifyingKey) -> String {
    format!("fp:{}", lillux::signature::compute_fingerprint(key))
}

fn is_fingerprint(value: &str) -> bool {
    value.strip_prefix("fp:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn require_fingerprint(flag: &str, value: &str) -> Result<()> {
    if is_fingerprint(value) {
        Ok(())
    } else {
        bail!("{flag} must be `fp:` and 64 lowercase hex characters, got `{value}`")
    }
}

/// The base64 public key the record holds for `fp`: the root's, or the one an
/// `add_key` event carried.
fn public_in_record(record: &PrincipalRecord, fp: &str) -> Option<String> {
    if let Ok(root) = decode_public(&record.root_public)
        && fingerprint_of(&root) == fp
    {
        return Some(record.root_public.clone());
    }
    record.events.iter().find_map(|event| {
        if event.body.kind == PrincipalEventKind::AddKey && event.body.subject == fp {
            event.body.subject_public.clone()
        } else {
            None
        }
    })
}

fn kind_name(kind: PrincipalEventKind) -> &'static str {
    match kind {
        PrincipalEventKind::AddKey => "add_key",
        PrincipalEventKind::RetireKey => "retire_key",
        PrincipalEventKind::RevokeKey => "revoke_key",
        PrincipalEventKind::Vouch => "vouch",
        PrincipalEventKind::Unknown => "unknown",
    }
}

/// Run the engine's checks on `body` as the next event of `record`, before
/// anything is signed.
fn check_event(
    record: &PrincipalRecord,
    verified: &VerifiedPrincipalRecord,
    body: &PrincipalEventBody,
) -> Result<()> {
    if body.principal != record.principal {
        return Err(refusal(
            "principal_event_principal_mismatch",
            format!(
                "the event is for {} but the record is for {}",
                body.principal, record.principal
            ),
        ));
    }
    if body.seq != verified.head_seq() + 1 || body.previous != verified.head_digest() {
        return Err(refusal(
            "principal_event_stale",
            format!(
                "the event is seq {} after {}, but the record's next event is seq {} after {}; \
                 build the request again from the current record",
                body.seq,
                body.previous,
                verified.head_seq() + 1,
                verified.head_digest()
            ),
        ));
    }
    body.shape_check()
        .map_err(|error| refusal("principal_event_malformed", error))?;
    if body.signer == body.subject {
        return Err(refusal(
            "principal_event_signer_is_subject",
            "a key cannot sign an event about itself",
        ));
    }
    match verified.key_state(&body.signer) {
        None => {
            return Err(refusal(
                "principal_event_signer_unknown",
                format!("{} is not a key of this principal", body.signer),
            ));
        }
        Some(PrincipalKeyState::Active) => {}
        Some(_) => {
            return Err(refusal(
                "principal_event_signer_not_active",
                format!("{} is retired or revoked and cannot sign", body.signer),
            ));
        }
    }
    if public_in_record(record, &body.signer).as_deref() != Some(body.signer_public.as_str()) {
        return Err(refusal(
            "principal_event_signer_public_mismatch",
            "the event's signer public key is not the one the record holds for the signer",
        ));
    }
    let subject_state = verified.key_state(&body.subject);
    match body.kind {
        PrincipalEventKind::AddKey => {
            if subject_state.is_some() {
                return Err(refusal(
                    "principal_event_key_already_present",
                    format!("{} is already in the record", body.subject),
                ));
            }
        }
        PrincipalEventKind::RetireKey => match subject_state {
            Some(PrincipalKeyState::Active) => {}
            None => {
                return Err(refusal(
                    "principal_event_subject_unknown",
                    format!("{} is not a key of this principal", body.subject),
                ));
            }
            Some(_) => {
                return Err(refusal(
                    "principal_event_subject_not_active",
                    format!("{} is not active, so it cannot be retired", body.subject),
                ));
            }
        },
        PrincipalEventKind::RevokeKey => match subject_state {
            Some(PrincipalKeyState::Active | PrincipalKeyState::Retired) => {}
            None => {
                return Err(refusal(
                    "principal_event_subject_unknown",
                    format!("{} is not a key of this principal", body.subject),
                ));
            }
            Some(PrincipalKeyState::Revoked) => {
                return Err(refusal(
                    "principal_event_subject_already_revoked",
                    format!("{} is already revoked", body.subject),
                ));
            }
        },
        PrincipalEventKind::Vouch => {
            return Err(refusal(
                "principal_event_kind_unsupported",
                "vouch events are not authored by these verbs",
            ));
        }
        PrincipalEventKind::Unknown => {
            return Err(refusal(
                "principal_event_kind_unsupported",
                "an event of a kind this build does not know is not authored by these verbs",
            ));
        }
    }
    Ok(())
}

/// The next event's body for `record`, checked.
fn build_body(
    record: &PrincipalRecord,
    verified: &VerifiedPrincipalRecord,
    kind: PrincipalEventKind,
    subject: &str,
    subject_public: Option<String>,
    signer: &str,
) -> Result<PrincipalEventBody> {
    let signer_public = public_in_record(record, signer).ok_or_else(|| {
        refusal(
            "principal_event_signer_unknown",
            format!("{signer} is not a key of this principal"),
        )
    })?;
    let body = PrincipalEventBody {
        schema: PRINCIPAL_EVENT_SCHEMA.to_owned(),
        principal: record.principal.clone(),
        seq: verified.head_seq() + 1,
        previous: verified.head_digest().to_owned(),
        kind,
        subject: subject.to_owned(),
        subject_public,
        vouched: Vec::new(),
        signer: signer.to_owned(),
        signer_public,
    };
    check_event(record, verified, &body)?;
    Ok(body)
}

/// What the person is shown before a signature, one fact per line.
fn describe(
    record: &PrincipalRecord,
    verified: &VerifiedPrincipalRecord,
    body: &PrincipalEventBody,
) -> Vec<String> {
    let mut lines = vec![
        format!("principal {}", body.principal),
        format!("event {} seq {}", kind_name(body.kind), body.seq),
        format!("subject {}", body.subject),
        format!("signer {}", body.signer),
    ];
    if matches!(
        body.kind,
        PrincipalEventKind::RetireKey | PrincipalEventKind::RevokeKey
    ) {
        let root = decode_public(&record.root_public)
            .map(|key| fingerprint_of(&key))
            .unwrap_or_default();
        if body.subject == root {
            lines.push("the subject is the root key".to_owned());
        }
        let others_active = verified
            .keys()
            .filter(|(fp, state)| *state == PrincipalKeyState::Active && *fp != body.subject)
            .count();
        if others_active == 1 {
            lines.push(format!(
                "{} would be left as the only active key",
                body.signer
            ));
        }
    }
    lines
}

fn show(console: &crate::tty::Console, lines: &[String]) -> Result<()> {
    for line in lines {
        console.text(&format!("{line}\n"))?;
    }
    Ok(())
}

/// Sign `body` as `signer`, after showing the person `lines`.
fn sign_body(
    signer: &dyn EventSigner,
    lines: &[String],
    body: &PrincipalEventBody,
) -> Result<String> {
    let (domain, payload) = body.signing_domain_and_payload()?;
    let signature = signer.sign(&lines.join("; "), domain, &payload)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()))
}

/// `record` with `event` appended, verified as a whole.
fn extend_record(
    record: &PrincipalRecord,
    event: SignedPrincipalEvent,
) -> Result<(PrincipalRecord, VerifiedPrincipalRecord)> {
    let mut extended = record.clone();
    extended.events.push(event);
    let verified = verify_offline(&extended)?;
    Ok((extended, verified))
}

/// Verify `record` with no node's owner facts. These verbs read no node, so
/// every key is judged under the principal-key row; the node judges the record
/// again with its own facts when it is pinned.
pub(crate) fn verify_offline(
    record: &PrincipalRecord,
) -> std::result::Result<VerifiedPrincipalRecord, ryeos_engine::trust::PrincipalRecordRefusal> {
    record.verify_owned(&ryeos_engine::trust::PrincipalOwnerFacts::default())
}

/// The verified view of `record`, refused with the engine's own code when it
/// does not verify.
fn verified_of(record: &PrincipalRecord) -> Result<VerifiedPrincipalRecord> {
    verify_offline(record).map_err(anyhow::Error::from)
}

/// Build and sign the half-signed request that admits `subject`.
fn make_add_key_request(
    record: &PrincipalRecord,
    subject: &dyn EventSigner,
    signer_fp: &str,
    console: &crate::tty::Console,
) -> Result<AddKeyRequest> {
    let verified = verified_of(record)?;
    let body = build_body(
        record,
        &verified,
        PrincipalEventKind::AddKey,
        subject.fingerprint(),
        Some(subject.public_b64().to_owned()),
        signer_fp,
    )?;
    let lines = describe(record, &verified, &body);
    show(console, &lines)?;
    let subject_signature = sign_body(subject, &lines, &body)?;
    Ok(AddKeyRequest {
        schema: REQUEST_SCHEMA.to_owned(),
        body,
        subject_signature,
    })
}

/// Check a request against the record's current state, then sign it as the
/// signer and return the extended record. The request's own signature is
/// verified before the signer is asked.
fn complete_add_key(
    record: &PrincipalRecord,
    request: &AddKeyRequest,
    signer: &dyn EventSigner,
    console: &crate::tty::Console,
) -> Result<(PrincipalRecord, VerifiedPrincipalRecord)> {
    if request.schema != REQUEST_SCHEMA {
        return Err(refusal(
            "principal_event_request_malformed",
            "the file is not an add-key request",
        ));
    }
    let body = &request.body;
    if body.kind != PrincipalEventKind::AddKey {
        return Err(refusal(
            "principal_event_request_malformed",
            "the request is not an add_key event",
        ));
    }
    let verified = verified_of(record)?;
    check_event(record, &verified, body)?;
    if signer.fingerprint() != body.signer {
        return Err(refusal(
            "principal_event_signer_key_mismatch",
            format!(
                "the request names signer {} but the key given is {}",
                body.signer,
                signer.fingerprint()
            ),
        ));
    }
    let subject_public = body.subject_public.as_deref().ok_or_else(|| {
        refusal(
            "principal_event_request_malformed",
            "the request carries no subject public key",
        )
    })?;
    let subject_key = decode_public(subject_public)
        .map_err(|error| refusal("principal_event_request_malformed", error))?;
    if fingerprint_of(&subject_key) != body.subject {
        return Err(refusal(
            "principal_event_subject_key_mismatch",
            "the subject's public key does not hash to the subject",
        ));
    }
    let signature_bytes = base64::engine::general_purpose::STANDARD
        .decode(&request.subject_signature)
        .map_err(|_| {
            refusal(
                "principal_event_request_tampered",
                "the subject signature is not base64",
            )
        })?;
    let subject_signature = Signature::from_slice(&signature_bytes).map_err(|_| {
        refusal(
            "principal_event_request_tampered",
            "the subject signature is not a signature",
        )
    })?;
    // The subject signed the bytes the wallet frames for this event: the bare
    // hex digest of `"<domain>\n" + <body>`, the text the record's verifier
    // checks every signature over.
    let (domain, payload) = body.signing_domain_and_payload()?;
    let signed = ryeos_client_transport::wallet::domains::frame(domain, &payload)
        .map_err(|error| refusal("principal_event_request_malformed", error))?;
    if lillux::crypto::verify_ed25519(&subject_key, &signed, &subject_signature).is_err() {
        return Err(refusal(
            "principal_event_request_tampered",
            "the subject signature does not cover this event; the request was changed after the \
             new key signed it",
        ));
    }
    let lines = describe(record, &verified, body);
    show(console, &lines)?;
    let signature = sign_body(signer, &lines, body)?;
    extend_record(
        record,
        SignedPrincipalEvent {
            body: body.clone(),
            signature,
            subject_signature: Some(request.subject_signature.clone()),
        },
    )
}

/// Both keys sign an `add_key`, the new key first.
fn add_key_one_step(
    record: &PrincipalRecord,
    subject: &dyn EventSigner,
    signer: &dyn EventSigner,
    console: &crate::tty::Console,
) -> Result<(PrincipalRecord, VerifiedPrincipalRecord)> {
    add_key_with(record, subject, signer, &mut |lines| show(console, lines))
}

/// [`add_key_one_step`] with the caller choosing how the person is shown the
/// event before either key signs.
pub(crate) fn add_key_with(
    record: &PrincipalRecord,
    subject: &dyn EventSigner,
    signer: &dyn EventSigner,
    show_lines: &mut dyn FnMut(&[String]) -> Result<()>,
) -> Result<(PrincipalRecord, VerifiedPrincipalRecord)> {
    let verified = verified_of(record)?;
    let body = build_body(
        record,
        &verified,
        PrincipalEventKind::AddKey,
        subject.fingerprint(),
        Some(subject.public_b64().to_owned()),
        signer.fingerprint(),
    )?;
    let lines = describe(record, &verified, &body);
    show_lines(&lines)?;
    let subject_signature = sign_body(subject, &lines, &body)?;
    let signature = sign_body(signer, &lines, &body)?;
    extend_record(
        record,
        SignedPrincipalEvent {
            body,
            signature,
            subject_signature: Some(subject_signature),
        },
    )
}

/// A retire or revoke of `subject_fp`, signed by `signer`.
fn single_signature_event(
    record: &PrincipalRecord,
    kind: PrincipalEventKind,
    subject_fp: &str,
    signer: &dyn EventSigner,
    console: &crate::tty::Console,
) -> Result<(PrincipalRecord, VerifiedPrincipalRecord)> {
    single_signature_event_with(record, kind, subject_fp, signer, &mut |lines| {
        show(console, lines)
    })
}

/// [`single_signature_event`] with the caller choosing how the person is shown
/// the event before the key signs.
pub(crate) fn single_signature_event_with(
    record: &PrincipalRecord,
    kind: PrincipalEventKind,
    subject_fp: &str,
    signer: &dyn EventSigner,
    show_lines: &mut dyn FnMut(&[String]) -> Result<()>,
) -> Result<(PrincipalRecord, VerifiedPrincipalRecord)> {
    let verified = verified_of(record)?;
    let body = build_body(
        record,
        &verified,
        kind,
        subject_fp,
        None,
        signer.fingerprint(),
    )?;
    let lines = describe(record, &verified, &body);
    show_lines(&lines)?;
    let signature = sign_body(signer, &lines, &body)?;
    extend_record(
        record,
        SignedPrincipalEvent {
            body,
            signature,
            subject_signature: None,
        },
    )
}

/// Where `--out` really is, or the typed refusal: never the record being
/// extended, never inside an app root's `.ryeos/node`, never a link.
fn resolve_out(out: &Path, record: &Path) -> Result<PathBuf> {
    let name = out
        .file_name()
        .ok_or_else(|| refusal("principal_event_out_refused", "--out names no file"))?;
    let parent = match out.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent = parent.canonicalize().map_err(|error| {
        refusal(
            "principal_event_out_refused",
            format!(
                "--out's directory {} is not usable: {error}",
                parent.display()
            ),
        )
    })?;
    let resolved = parent.join(name);
    if let Ok(metadata) = std::fs::symlink_metadata(&resolved)
        && metadata.file_type().is_symlink()
    {
        return Err(refusal(
            "principal_event_out_refused",
            "--out is a link; the write never follows one",
        ));
    }
    let parts: Vec<_> = resolved
        .components()
        .map(|part| part.as_os_str().to_owned())
        .collect();
    if parts
        .windows(2)
        .any(|pair| pair[0] == ".ryeos" && pair[1] == "node")
    {
        return Err(refusal(
            "principal_event_out_refused",
            "--out is inside an app root's .ryeos/node; apply the record with \
             `ryeos trust principal pin` instead",
        ));
    }
    if let Ok(record) = record.canonicalize()
        && record == resolved
    {
        return Err(refusal(
            "principal_event_out_refused",
            "--out is the --record file; the record is never overwritten in place",
        ));
    }
    Ok(resolved)
}

fn write_public_file(path: &Path, bytes: &[u8]) -> Result<()> {
    lillux::atomic_write_with_mode(path, bytes, PUBLIC_FILE_MODE)
        .map_err(|error| anyhow!("write {}: {error}", path.display()))
}

fn read_record(path: &Path) -> Result<PrincipalRecord> {
    let bytes = crate::offline_apply::read_input(path, "principal record", RECORD_MAX_BYTES)?;
    parse_record(&bytes)
}

/// Parse a principal record and verify its own chain and signatures. The
/// verbs read no node, so the node-side owner checks happen at the pin.
fn parse_record(bytes: &[u8]) -> Result<PrincipalRecord> {
    let record: PrincipalRecord = serde_json::from_slice(bytes)
        .map_err(|error| anyhow!("principal record is not a valid record: {error}"))?;
    verify_offline(&record)
        .map_err(|error| anyhow!("principal record does not verify: {error}"))?;
    Ok(record)
}

fn write_record(
    console: &crate::tty::Console,
    out: &Path,
    record: &PrincipalRecord,
    verified: &VerifiedPrincipalRecord,
) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(record)?;
    bytes.push(b'\n');
    write_public_file(out, &bytes)?;
    console.text(&format!(
        "wrote {}\nhead {} {}\napply it on a node with `ryeos trust principal pin --record {} \
         --expect-head {}`\n",
        out.display(),
        verified.head_seq(),
        verified.head_digest(),
        out.display(),
        verified.head_digest()
    ))?;
    Ok(())
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos trust principal add-key",
    about = "Add a key to a principal record: the new key and an active key both sign",
    long_about = "Reads a principal record and writes it with one more key to --out; the record is never overwritten in place and no node state is touched. Both keys sign the same event, the new key first, each through the wallet with the password asked again. With both key files here, one command does both signatures. When the new key is on another device, run `ryeos trust principal add-key request` there and `ryeos trust principal add-key complete` where an active key is. Apply the result with `ryeos trust principal pin`.",
    no_binary_name = true
)]
struct AddKeyArgs {
    /// The principal record file (JSON).
    #[arg(long = "record")]
    record: PathBuf,

    /// The key file of the key being added.
    #[arg(long = "key")]
    key: PathBuf,

    /// The key file of an active key of the principal.
    #[arg(long = "signer-key")]
    signer_key: PathBuf,

    /// Where to write the extended record.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos trust principal add-key request",
    about = "Sign, as the new key, a request to join a principal",
    long_about = "Runs where the new key is. Builds the next event of the record with the new key as subject and the named active key as signer, signs it as the new key through the wallet, and writes the half-signed request to --out. Take the request to a device that holds the signer and run `ryeos trust principal add-key complete` there. The request is stale if the record moves on first.",
    no_binary_name = true
)]
struct AddKeyRequestArgs {
    /// The principal record file (JSON).
    #[arg(long = "record")]
    record: PathBuf,

    /// The key file of the key being added.
    #[arg(long = "key")]
    key: PathBuf,

    /// The active key that will admit it, `fp:<64 hex>`.
    #[arg(long = "signer")]
    signer: String,

    /// Where to write the request.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos trust principal add-key complete",
    about = "Admit the key a request names, signing as an active key of the principal",
    long_about = "Runs where an active key of the principal is. Refuses a request for another principal or one that is not the record's next event, checks the new key's signature and that its public key hashes to the subject, shows the principal, the new key, the event number and the signer, then signs as the signer through the wallet and writes the extended record to --out.",
    no_binary_name = true
)]
struct AddKeyCompleteArgs {
    /// The principal record file (JSON).
    #[arg(long = "record")]
    record: PathBuf,

    /// The request written by `add-key request`.
    #[arg(long = "request")]
    request: PathBuf,

    /// The key file of the active key that signs.
    #[arg(long = "signer-key")]
    signer_key: PathBuf,

    /// Where to write the extended record.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos trust principal retire-key",
    about = "Retire a key of a principal: it stops signing but its past statements stand",
    long_about = "Reads a principal record and writes it with a retire_key event to --out. One signature, by an active key of the principal other than the subject, through the wallet with the password asked again. The prompt says when the subject is the root key and when the signer would be left as the only active key. Apply the result with `ryeos trust principal pin`.",
    no_binary_name = true
)]
struct RetireKeyArgs {
    /// The principal record file (JSON).
    #[arg(long = "record")]
    record: PathBuf,

    /// The key to retire, `fp:<64 hex>`.
    #[arg(long = "subject")]
    subject: String,

    /// The key file of the active key that signs.
    #[arg(long = "signer-key")]
    signer_key: PathBuf,

    /// Where to write the extended record.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos trust principal revoke-key",
    about = "Revoke a key of a principal: its statements stand only if vouched",
    long_about = "Reads a principal record and writes it with a revoke_key event to --out. One signature, by an active key of the principal other than the subject, through the wallet with the password asked again. The prompt says when the subject is the root key and when the signer would be left as the only active key. Apply the result with `ryeos trust principal pin`.",
    no_binary_name = true
)]
struct RevokeKeyArgs {
    /// The principal record file (JSON).
    #[arg(long = "record")]
    record: PathBuf,

    /// The key to revoke, `fp:<64 hex>`.
    #[arg(long = "subject")]
    subject: String,

    /// The key file of the active key that signs.
    #[arg(long = "signer-key")]
    signer_key: PathBuf,

    /// Where to write the extended record.
    #[arg(long)]
    out: PathBuf,
}

/// `ryeos trust principal add-key [request|complete]`; `argv` follows the verb.
pub fn run_add_key(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    match argv.first().map(String::as_str) {
        Some("request") => run_request(&argv[1..], console),
        Some("complete") => run_complete(&argv[1..], console),
        _ => run_one_step(argv, console),
    }
}

fn run_one_step(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<AddKeyArgs>(argv, console)? else {
        return Ok(());
    };
    let out = resolve_out(&args.out, &args.record)?;
    let record = read_record(&args.record)?;
    let subject = WalletSigner::open(&args.key)?;
    let signer = WalletSigner::open(&args.signer_key)?;
    let (extended, verified) = add_key_one_step(&record, &subject, &signer, console)?;
    write_record(console, &out, &extended, &verified)
}

fn run_request(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<AddKeyRequestArgs>(argv, console)? else {
        return Ok(());
    };
    require_fingerprint("--signer", &args.signer)?;
    let out = resolve_out(&args.out, &args.record)?;
    let record = read_record(&args.record)?;
    let subject = WalletSigner::open(&args.key)?;
    let request = make_add_key_request(&record, &subject, &args.signer, console)?;
    let mut bytes = serde_json::to_vec_pretty(&request)?;
    bytes.push(b'\n');
    write_public_file(&out, &bytes)?;
    console.text(&format!(
        "wrote {}\ncarry it to a device that holds {} and run `ryeos trust principal add-key complete`\n",
        out.display(),
        args.signer
    ))?;
    Ok(())
}

fn run_complete(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<AddKeyCompleteArgs>(argv, console)? else {
        return Ok(());
    };
    let out = resolve_out(&args.out, &args.record)?;
    let record = read_record(&args.record)?;
    let bytes = crate::offline_apply::read_input(&args.request, "add-key request", 64 * 1024)?;
    let request: AddKeyRequest = serde_json::from_slice(&bytes)
        .map_err(|error| refusal("principal_event_request_malformed", error))?;
    let signer = WalletSigner::open(&args.signer_key)?;
    let (extended, verified) = complete_add_key(&record, &request, &signer, console)?;
    write_record(console, &out, &extended, &verified)
}

fn run_retire_or_revoke(
    kind: PrincipalEventKind,
    record: &Path,
    subject: &str,
    signer_key: &Path,
    out: &Path,
    console: &crate::tty::Console,
) -> Result<()> {
    require_fingerprint("--subject", subject)?;
    let out = resolve_out(out, record)?;
    let record = read_record(record)?;
    let signer = WalletSigner::open(signer_key)?;
    let (extended, verified) = single_signature_event(&record, kind, subject, &signer, console)?;
    write_record(console, &out, &extended, &verified)
}

/// `ryeos trust principal retire-key`; `argv` follows the verb.
pub fn run_retire_key(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<RetireKeyArgs>(argv, console)? else {
        return Ok(());
    };
    run_retire_or_revoke(
        PrincipalEventKind::RetireKey,
        &args.record,
        &args.subject,
        &args.signer_key,
        &args.out,
        console,
    )
}

/// `ryeos trust principal revoke-key`; `argv` follows the verb.
pub fn run_revoke_key(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<RevokeKeyArgs>(argv, console)? else {
        return Ok(());
    };
    run_retire_or_revoke(
        PrincipalEventKind::RevokeKey,
        &args.record,
        &args.subject,
        &args.signer_key,
        &args.out,
        console,
    )
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use lillux::crypto::{Signer as _, SigningKey};
    use ryeos_client_transport::wallet::domains::{
        PRINCIPAL_EVENT_DOMAIN, frame, requires_step_up,
    };
    use ryeos_engine::trust::principal_record_for_tests;

    use super::*;

    struct TestSigner {
        key: SigningKey,
        fingerprint: String,
        public: String,
        /// (domain, summary) of each signature asked for.
        calls: RefCell<Vec<(String, String)>>,
    }

    impl TestSigner {
        fn new(byte: u8) -> Self {
            let key = SigningKey::from_bytes(&[byte; 32]);
            Self {
                fingerprint: fingerprint_of(&key.verifying_key()),
                public: tagged_public(&key.verifying_key()),
                key,
                calls: RefCell::new(Vec::new()),
            }
        }

        fn calls(&self) -> usize {
            self.calls.borrow().len()
        }
    }

    impl EventSigner for TestSigner {
        fn fingerprint(&self) -> &str {
            &self.fingerprint
        }

        fn public_b64(&self) -> &str {
            &self.public
        }

        fn sign(&self, summary: &str, domain: &str, payload: &[u8]) -> Result<Signature> {
            self.calls
                .borrow_mut()
                .push((domain.to_owned(), summary.to_owned()));
            Ok(self.key.sign(&frame(domain, payload)?))
        }
    }

    fn console() -> crate::tty::Console {
        crate::tty::Console::detect(true)
    }

    fn code(error: &anyhow::Error) -> String {
        error
            .to_string()
            .split(':')
            .next()
            .unwrap_or_default()
            .to_owned()
    }

    /// A record whose root is key 1 with `adds` added by the root.
    fn record_with(adds: &[&TestSigner]) -> PrincipalRecord {
        let root = SigningKey::from_bytes(&[1; 32]);
        let keys: Vec<SigningKey> = adds.iter().map(|signer| signer.key.clone()).collect();
        let events: Vec<_> = keys
            .iter()
            .map(|key| (PrincipalEventKind::AddKey, &root, key))
            .collect();
        principal_record_for_tests(&root, &events)
    }

    #[test]
    fn a_one_step_add_key_verifies_and_both_keys_sign_under_the_event_domain() {
        let root = TestSigner::new(1);
        let new = TestSigner::new(2);
        let record = record_with(&[]);
        let (extended, verified) = add_key_one_step(&record, &new, &root, &console()).unwrap();
        assert_eq!(verified.head_seq(), 1);
        assert_eq!(
            verified.key_state(new.fingerprint()),
            Some(PrincipalKeyState::Active)
        );
        assert!(extended.events[0].subject_signature.is_some());
        for signer in [&root, &new] {
            let calls = signer.calls.borrow();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].0, PRINCIPAL_EVENT_DOMAIN);
            // The prompt names the principal, the event, the subject and the signer.
            assert!(calls[0].1.contains(&record.principal), "{}", calls[0].1);
            assert!(calls[0].1.contains("seq 1"), "{}", calls[0].1);
            assert!(calls[0].1.contains(new.fingerprint()), "{}", calls[0].1);
            assert!(calls[0].1.contains(root.fingerprint()), "{}", calls[0].1);
        }
        // Each is a step-up domain, so the wallet asks for the password again.
        assert!(requires_step_up(PRINCIPAL_EVENT_DOMAIN));
    }

    #[test]
    fn an_add_key_with_one_signature_only_does_not_verify_or_pin() {
        let root = TestSigner::new(1);
        let new = TestSigner::new(2);
        let record = record_with(&[]);
        let (extended, _) = add_key_one_step(&record, &new, &root, &console()).unwrap();

        let mut signer_only = extended.clone();
        signer_only.events[0].subject_signature = None;
        let error = signer_only.verify().unwrap_err();
        assert_eq!(error.code(), "principal_record_bad_signature");
        let bytes = serde_json::to_vec(&signer_only).unwrap();
        assert!(parse_record(&bytes).is_err());

        // The subject's signature alone: the signer's is replaced by the subject's.
        let mut subject_only = extended.clone();
        subject_only.events[0].signature =
            subject_only.events[0].subject_signature.clone().unwrap();
        assert_eq!(
            subject_only.verify().unwrap_err().code(),
            "principal_record_bad_signature"
        );
        let bytes = serde_json::to_vec(&subject_only).unwrap();
        assert!(parse_record(&bytes).is_err());

        // `complete` refuses a request whose subject signature is not the new key's.
        let request = make_add_key_request(&record, &new, root.fingerprint(), &console()).unwrap();
        let mut forged = request.clone();
        forged.subject_signature = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
        let fresh_root = TestSigner::new(1);
        let error = complete_add_key(&record, &forged, &fresh_root, &console()).unwrap_err();
        assert_eq!(code(&error), "principal_event_request_tampered");
        assert_eq!(fresh_root.calls(), 0);
    }

    #[test]
    fn a_retired_key_and_a_revoked_key_cannot_sign_an_add_key_before_any_prompt() {
        let root = TestSigner::new(1);
        let second = TestSigner::new(2);
        let third = TestSigner::new(3);
        let record = record_with(&[&second]);
        let (retired, _) = single_signature_event(
            &record,
            PrincipalEventKind::RetireKey,
            second.fingerprint(),
            &root,
            &console(),
        )
        .unwrap();
        let new = TestSigner::new(4);
        let error = add_key_one_step(&retired, &new, &second, &console()).unwrap_err();
        assert_eq!(code(&error), "principal_event_signer_not_active");
        let (revoked, _) = single_signature_event(
            &retired,
            PrincipalEventKind::RevokeKey,
            second.fingerprint(),
            &root,
            &console(),
        )
        .unwrap();
        let error = add_key_one_step(&revoked, &new, &second, &console()).unwrap_err();
        assert_eq!(code(&error), "principal_event_signer_not_active");
        assert_eq!(new.calls(), 0);
        assert_eq!(second.calls(), 0);
        // Another key of the principal still works.
        assert!(add_key_one_step(&revoked, &third, &root, &console()).is_ok());
    }

    #[test]
    fn the_two_device_flow_gives_a_record_that_verifies_with_one_prompt_per_device() {
        let root = TestSigner::new(1);
        let device_b = TestSigner::new(2);
        let record = record_with(&[]);
        let request =
            make_add_key_request(&record, &device_b, root.fingerprint(), &console()).unwrap();
        assert_eq!(device_b.calls(), 1);
        assert_eq!(root.calls(), 0);
        let bytes = serde_json::to_vec(&request).unwrap();
        let request: AddKeyRequest = serde_json::from_slice(&bytes).unwrap();
        let (extended, verified) = complete_add_key(&record, &request, &root, &console()).unwrap();
        assert_eq!(root.calls(), 1);
        assert_eq!(
            verified.key_state(device_b.fingerprint()),
            Some(PrincipalKeyState::Active)
        );
        extended.verify().unwrap();
        // Both devices asked under the step-up event domain, and the request
        // prompt named the principal, the signer and the seq.
        for signer in [&root, &device_b] {
            assert_eq!(signer.calls.borrow()[0].0, PRINCIPAL_EVENT_DOMAIN);
        }
        let asked = device_b.calls.borrow()[0].1.clone();
        assert!(asked.contains(&record.principal), "{asked}");
        assert!(asked.contains(root.fingerprint()), "{asked}");
        assert!(asked.contains("seq 1"), "{asked}");
    }

    #[test]
    fn a_stale_request_is_refused_at_complete_before_the_signer_is_asked() {
        let root = TestSigner::new(1);
        let device_b = TestSigner::new(2);
        let other = TestSigner::new(3);
        let record = record_with(&[]);
        let request =
            make_add_key_request(&record, &device_b, root.fingerprint(), &console()).unwrap();
        // The record moves on after the request was made.
        let (moved, _) = add_key_one_step(&record, &other, &root, &console()).unwrap();
        let before = root.calls();
        let error = complete_add_key(&moved, &request, &root, &console()).unwrap_err();
        assert_eq!(code(&error), "principal_event_stale");
        assert_eq!(root.calls(), before);
    }

    #[test]
    fn a_request_for_another_principal_is_refused() {
        let root = TestSigner::new(1);
        let device_b = TestSigner::new(2);
        let record = record_with(&[]);
        let request =
            make_add_key_request(&record, &device_b, root.fingerprint(), &console()).unwrap();
        let foreign_root = SigningKey::from_bytes(&[9; 32]);
        let foreign = principal_record_for_tests(&foreign_root, &[]);
        let error = complete_add_key(&foreign, &request, &root, &console()).unwrap_err();
        assert_eq!(code(&error), "principal_event_principal_mismatch");
        assert_eq!(root.calls(), 0);
    }

    #[test]
    fn a_request_changed_after_the_new_key_signed_it_is_refused() {
        let root = TestSigner::new(1);
        let second = TestSigner::new(2);
        let device_b = TestSigner::new(3);
        let record = record_with(&[&second]);
        let request =
            make_add_key_request(&record, &device_b, root.fingerprint(), &console()).unwrap();
        // Swap the signer for another active key of the principal: every hash
        // still lines up, only the new key's signature stops covering it.
        let mut changed = request.clone();
        changed.body.signer = second.fingerprint().to_owned();
        changed.body.signer_public = second.public.clone();
        let error = complete_add_key(&record, &changed, &second, &console()).unwrap_err();
        assert_eq!(code(&error), "principal_event_request_tampered");
        assert_eq!(second.calls(), 0);
        // The unchanged request still completes.
        assert!(complete_add_key(&record, &request, &root, &console()).is_ok());
    }

    #[test]
    fn a_signer_key_other_than_the_one_the_request_names_is_refused() {
        let root = TestSigner::new(1);
        let second = TestSigner::new(2);
        let device_b = TestSigner::new(3);
        let record = record_with(&[&second]);
        let request =
            make_add_key_request(&record, &device_b, root.fingerprint(), &console()).unwrap();
        let error = complete_add_key(&record, &request, &second, &console()).unwrap_err();
        assert_eq!(code(&error), "principal_event_signer_key_mismatch");
        assert_eq!(second.calls(), 0);
    }

    #[test]
    fn retire_then_revoke_of_a_second_key_each_verify_and_the_key_stops_standing() {
        let root = TestSigner::new(1);
        let second = TestSigner::new(2);
        let record = record_with(&[&second]);
        let (retired, verified) = single_signature_event(
            &record,
            PrincipalEventKind::RetireKey,
            second.fingerprint(),
            &root,
            &console(),
        )
        .unwrap();
        assert_eq!(
            verified.key_state(second.fingerprint()),
            Some(PrincipalKeyState::Retired)
        );
        assert!(retired.events.last().unwrap().subject_signature.is_none());
        let (_, verified) = single_signature_event(
            &retired,
            PrincipalEventKind::RevokeKey,
            second.fingerprint(),
            &root,
            &console(),
        )
        .unwrap();
        assert_eq!(
            verified.key_state(second.fingerprint()),
            Some(PrincipalKeyState::Revoked)
        );
        assert_eq!(verified.head_seq(), 3);
        // Neither state is active any more.
        assert_ne!(
            verified.key_state(second.fingerprint()),
            Some(PrincipalKeyState::Active)
        );
    }

    #[test]
    fn typed_refusals_come_before_any_signature() {
        let root = TestSigner::new(1);
        let second = TestSigner::new(2);
        let stranger = TestSigner::new(7);
        let record = record_with(&[&second]);
        let attempts = [
            // signer equal to the subject
            single_signature_event(
                &record,
                PrincipalEventKind::RetireKey,
                root.fingerprint(),
                &root,
                &console(),
            ),
            // unknown signer
            single_signature_event(
                &record,
                PrincipalEventKind::RetireKey,
                second.fingerprint(),
                &stranger,
                &console(),
            ),
            // subject already present
            add_key_one_step(&record, &second, &root, &console()),
        ];
        let codes: Vec<String> = attempts
            .iter()
            .map(|result| code(result.as_ref().unwrap_err()))
            .collect();
        assert_eq!(
            codes,
            [
                "principal_event_signer_is_subject",
                "principal_event_signer_unknown",
                "principal_event_key_already_present"
            ]
        );
        // A subject the record never names, and a revoke of a revoked key.
        let unknown = single_signature_event(
            &record,
            PrincipalEventKind::RetireKey,
            stranger.fingerprint(),
            &root,
            &console(),
        )
        .unwrap_err();
        assert_eq!(code(&unknown), "principal_event_subject_unknown");
        let (revoked, _) = single_signature_event(
            &record,
            PrincipalEventKind::RevokeKey,
            second.fingerprint(),
            &root,
            &console(),
        )
        .unwrap();
        let again = single_signature_event(
            &revoked,
            PrincipalEventKind::RevokeKey,
            second.fingerprint(),
            &root,
            &console(),
        )
        .unwrap_err();
        assert_eq!(code(&again), "principal_event_subject_already_revoked");
        let retire_revoked = single_signature_event(
            &revoked,
            PrincipalEventKind::RetireKey,
            second.fingerprint(),
            &root,
            &console(),
        )
        .unwrap_err();
        assert_eq!(code(&retire_revoked), "principal_event_subject_not_active");
        // A stale head is typed, and so is a record that does not verify.
        let mut broken = record.clone();
        broken.events[0].signature = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
        let error = single_signature_event(
            &broken,
            PrincipalEventKind::RetireKey,
            second.fingerprint(),
            &root,
            &console(),
        )
        .unwrap_err();
        assert_eq!(code(&error), "principal_record_bad_signature");
        assert_eq!(root.calls() + stranger.calls() + second.calls(), 1);
    }

    #[test]
    fn the_prompt_warns_about_a_root_subject_and_a_last_active_signer() {
        let root = TestSigner::new(1);
        let second = TestSigner::new(2);
        let record = record_with(&[&second]);
        let verified = record.verify().unwrap();
        let body = build_body(
            &record,
            &verified,
            PrincipalEventKind::RetireKey,
            root.fingerprint(),
            None,
            second.fingerprint(),
        )
        .unwrap();
        let lines = describe(&record, &verified, &body);
        assert!(
            lines
                .iter()
                .any(|line| line == "the subject is the root key")
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("would be left as the only active key"))
        );
        // A third active key means neither warning applies to a plain retire.
        let third = TestSigner::new(3);
        let record = record_with(&[&second, &third]);
        let verified = record.verify().unwrap();
        let body = build_body(
            &record,
            &verified,
            PrincipalEventKind::RetireKey,
            second.fingerprint(),
            None,
            root.fingerprint(),
        )
        .unwrap();
        let lines = describe(&record, &verified, &body);
        assert!(!lines.iter().any(|line| line.contains("root key")));
        assert!(!lines.iter().any(|line| line.contains("only active key")));
        // A retire that leaves the signer alone says so.
        let record = record_with(&[&second]);
        let verified = record.verify().unwrap();
        let body = build_body(
            &record,
            &verified,
            PrincipalEventKind::RevokeKey,
            second.fingerprint(),
            None,
            root.fingerprint(),
        )
        .unwrap();
        let lines = describe(&record, &verified, &body);
        assert!(
            lines
                .iter()
                .any(|line| line.contains("would be left as the only active key"))
        );
    }

    #[test]
    fn out_is_refused_when_it_is_the_record_inside_node_state_or_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let record = dir.path().join("record.json");
        std::fs::write(&record, b"{}").unwrap();
        // The record itself, spelled two ways.
        let error = resolve_out(&record, &record).unwrap_err();
        assert_eq!(code(&error), "principal_event_out_refused");
        let indirect = dir.path().join(".").join("record.json");
        assert_eq!(
            code(&resolve_out(&indirect, &record).unwrap_err()),
            "principal_event_out_refused"
        );
        // Inside an app root's `.ryeos/node`.
        let node = dir.path().join("app").join(".ryeos").join("node");
        std::fs::create_dir_all(&node).unwrap();
        let error = resolve_out(&node.join("principals.json"), &record).unwrap_err();
        assert_eq!(code(&error), "principal_event_out_refused");
        // A link, to anywhere.
        let target = dir.path().join("elsewhere.json");
        let link = dir.path().join("link.json");
        lillux::create_tree_symlink(&target, &link).unwrap();
        assert_eq!(
            code(&resolve_out(&link, &record).unwrap_err()),
            "principal_event_out_refused"
        );
        // An ordinary new file beside the record is fine.
        let fine = resolve_out(&dir.path().join("extended.json"), &record).unwrap();
        assert!(fine.ends_with("extended.json"));
    }

    #[test]
    fn a_written_record_is_public_and_replaces_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("record.json");
        write_public_file(&out, b"first").unwrap();
        write_public_file(&out, b"second").unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"second");
        let mode = lillux::permission_mode_for_test(&out).unwrap();
        // Never wider than 0644, whatever the umask took away.
        assert_eq!(mode & !0o644, 0);
        assert_ne!(mode & 0o400, 0);
    }
}
