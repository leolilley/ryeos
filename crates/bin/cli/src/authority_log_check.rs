//! `ryeos node authority-log check`: check the node's authority log against
//! the head this client pinned before.
//!
//! The pin file is the client's own: it keeps the node's public key, taken
//! from the node's public identity the first time, and the last head that
//! extended the pin. Every later check verifies the head with that key, so a
//! node whose log was rolled back to an older head, forked, or answered by
//! another key is reported by its typed code, and the pin moves only when the
//! log extends it.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use base64::Engine as _;
use clap::Parser;
use lillux::crypto::PublicKey;
use ryeos_node_runtime::authority_log::pin::{Fetched, Pin, PinCheck, check};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const READ_REF: &str = "service:authority-log/read";
const PIN_SCHEMA: &str = "ryeos.authority-log-pin/v1";

#[derive(Parser, Debug)]
#[command(
    name = "ryeos node authority-log check",
    about = "Check the node's authority log against the head pinned before, and pin the new head",
    long_about = "Reads the node's authority log (service:authority-log/read) from the pinned sequence and checks it against the pin file: a head behind the pin is authority_log_rollback, a different entry at the pinned sequence authority_log_fork, a head signed by another key than the one pinned authority_log_node_key_changed. The pin moves only when the log extends it. The first check pins the node's public key and its head.",
    no_binary_name = true,
    disable_help_flag = true
)]
pub(crate) struct Args {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    app_root: Option<PathBuf>,

    /// The client's pin file. Keep it off the node's volume: a pin restored
    /// from the node's own backup proves nothing.
    #[arg(long)]
    pin_file: PathBuf,

    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
}

/// What a client keeps between checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PinFile {
    pub schema: String,
    /// The node's public key, base64, pinned at the first check.
    pub node_key: String,
    pub pin: Pin,
}

impl PinFile {
    fn key(&self) -> Result<PublicKey> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&self.node_key)
            .context("the pin file's node key is not base64")?;
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("the pin file's node key is not 32 bytes"))?;
        Ok(PublicKey::from_raw(
            lillux::crypto::KeyAlgorithm::Ed25519,
            &bytes,
        )?)
    }
}

/// The result of one check: its typed code, what to print, and the pin file
/// to store (only when the log extends the pin, or on the first check).
#[derive(Debug)]
pub(crate) struct Judgement {
    pub code: &'static str,
    pub detail: Value,
    pub store: Option<PinFile>,
}

/// Judge what the node answered (`None`: no signed head) against `stored`.
/// `first_key` is the node's public key, used only when nothing is pinned.
pub(crate) fn judge(
    stored: Option<&PinFile>,
    first_key: &PublicKey,
    fetched: Option<&Fetched>,
) -> Result<Judgement> {
    let Some(fetched) = fetched else {
        return Ok(Judgement {
            code: "authority_log_unsigned",
            detail: json!({"message": "the node's authority log has no signed head"}),
            store: None,
        });
    };
    let Some(stored) = stored else {
        if fetched.head.verify(first_key).is_err() {
            return Ok(Judgement {
                code: "authority_log_unverifiable",
                detail: json!({"message": "the head is not signed by the node's public key"}),
                store: None,
            });
        }
        let pin = Pin::of(&fetched.head);
        return Ok(Judgement {
            code: "ok",
            detail: json!({"pinned": pin.seq, "first": true}),
            store: Some(PinFile {
                schema: PIN_SCHEMA.to_owned(),
                node_key: base64::engine::general_purpose::STANDARD.encode(first_key.raw_bytes()),
                pin,
            }),
        });
    };
    let key = stored.key()?;
    if fetched.head.verify(&key).is_err() {
        return Ok(Judgement {
            code: "authority_log_node_key_changed",
            detail: json!({
                "message": "the head is not signed by the node key this client pinned",
                "pinned": stored.pin.seq,
            }),
            store: None,
        });
    }
    let outcome = check(&stored.pin, fetched, &key);
    let code = outcome.code();
    Ok(match outcome {
        PinCheck::Extends(pin) => Judgement {
            code,
            detail: json!({"pinned": pin.seq, "was": stored.pin.seq}),
            store: Some(PinFile {
                pin,
                ..stored.clone()
            }),
        },
        PinCheck::Rollback { pinned, head } => Judgement {
            code,
            detail: json!({"pinned": pinned, "head": head,
                "message": "the node's head is behind the head this client pinned"}),
            store: None,
        },
        PinCheck::Fork { seq } => Judgement {
            code,
            detail: json!({"seq": seq,
                "message": "the entry at the pinned sequence is not the one pinned"}),
            store: None,
        },
        PinCheck::PinTrimmed {
            pinned,
            trimmed_through,
        } => Judgement {
            code,
            detail: json!({"pinned": pinned, "trimmed_through": trimmed_through,
                "message": "the pin is older than the node's envelope window and was trimmed; the new head is pinned"}),
            store: Some(PinFile {
                pin: Pin::of(&fetched.head),
                ..stored.clone()
            }),
        },
        PinCheck::PinTrimmedEarly {
            pinned,
            trimmed_through,
        } => Judgement {
            code,
            detail: json!({"pinned": pinned, "trimmed_through": trimmed_through,
                "message": "a checkpoint trimmed a pin younger than the node's envelope window"}),
            store: None,
        },
        PinCheck::Unverifiable(reason) => Judgement {
            code,
            detail: json!({"message": reason}),
            store: None,
        },
    })
}

/// Fetch the log from `from` to the head, page by page.
async fn fetch(app_root: &Path, from: u64) -> Result<Option<Fetched>> {
    let read = |from: u64| async move {
        crate::dispatcher::execute_service(app_root, READ_REF, json!({"from": from}))
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))
    };
    let first = match read(from).await {
        Ok(answer) => answer,
        Err(error) if format!("{error:#}").contains("authority_log_unsigned") => return Ok(None),
        Err(error) => return Err(error).context("read the node's authority log"),
    };
    let head: ryeos_node_runtime::authority_log::SignedHead =
        serde_json::from_value(first["head"].clone()).context("parse the log's head")?;
    let checkpoint = serde_json::from_value(first["checkpoint"].clone())
        .context("parse the log's checkpoint")?;
    let mut envelopes = Vec::new();
    let mut page = first;
    loop {
        for entry in page["entries"].as_array().into_iter().flatten() {
            let envelope: ryeos_node_runtime::authority_log::Envelope =
                serde_json::from_value(entry["envelope"].clone()).context("parse an envelope")?;
            if envelope.seq <= head.body.seq {
                envelopes.push(envelope);
            }
        }
        let next = envelopes.last().map_or(from, |last| last.seq + 1);
        if page["more"] != true || next > head.body.seq {
            break;
        }
        page = read(next).await?;
    }
    Ok(Some(Fetched {
        head,
        envelopes,
        checkpoint,
    }))
}

fn read_pin_file(path: &Path) -> Result<Option<PinFile>> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let file: PinFile = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse the pin file {}", path.display()))?;
            if file.schema != PIN_SCHEMA {
                bail!("the pin file {} is not {PIN_SCHEMA}", path.display());
            }
            Ok(Some(file))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read the pin file {}", path.display())),
    }
}

fn write_pin_file(path: &Path, file: &PinFile) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(file)?;
    let staged = path.with_extension("tmp");
    std::fs::write(&staged, bytes).with_context(|| format!("write {}", staged.display()))?;
    std::fs::rename(&staged, path).with_context(|| format!("write {}", path.display()))
}

pub(crate) async fn run(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = crate::lifecycle_commands::parse_or_render_help::<Args>(argv, console)? else {
        return Ok(());
    };
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root)?.app_root;
    let stored = read_pin_file(&args.pin_file)?;
    let first_key = match &stored {
        Some(stored) => stored.key()?,
        None => {
            ryeos_node_runtime::identity::NodeIdentity::load_public_identity(
                &ryeos_engine::trust::node_public_identity_path(&app_root),
            )?
            .verified_key()?
            .1
        }
    };
    let from = stored.as_ref().map_or(1, |stored| stored.pin.seq.max(1));
    let fetched = fetch(&app_root, from).await?;
    let judgement = judge(stored.as_ref(), &first_key, fetched.as_ref())?;
    if let Some(file) = &judgement.store {
        write_pin_file(&args.pin_file, file)?;
    }
    let report = json!({"code": judgement.code, "detail": judgement.detail});
    if args.json {
        crate::tty::write_json(&report)?;
    } else {
        console.text(&format!("{}: {}", judgement.code, judgement.detail))?;
    }
    if judgement.store.is_none() {
        bail!(
            "{}: the authority log does not extend this client's pin",
            judgement.code
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "authority_log_check_tests.rs"]
mod tests;
