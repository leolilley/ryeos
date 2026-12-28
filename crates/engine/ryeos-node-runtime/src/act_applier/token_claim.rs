//! A token claim's admission: a key that holds no grant redeems the one-time
//! token a minter made, and the claim's grant is written as the act that
//! spends the token. The claimant is not a caller the node holds a grant
//! for, so the applier judges the claim against what the token file, the log
//! and the minter hold now, inside its lock, in this order:
//! 1. the token file is still there with the digest the handler read
//!    (`admission_token_invalid`);
//! 2. the token has not expired (`admission_token_invalid`);
//! 3. no `grant_issue` entry by token already records this token's digest,
//!    so a spent token copied back from a backup claims nothing
//!    (`admission_token_invalid`);
//! 4. only then the minter: a key's token is judged by the grant that key
//!    still holds, with leave to pass each scope on, by the check a live
//!    request is judged by (`issuer_not_holding`), after the node's own
//!    reading of whether the key still acts for the identity that minted it.
//!    A node-minted token has no minter's grant to bound it.
//!
//! The token's removal and the grant's write are one act: both land or
//! neither does, so a refused claim leaves the token as it was and a spent
//! one leaves no file. The entry records the token's digest, the claim as
//! signed (the digest of what the claimant signed and the signature over
//! it) and the minter's grant with its place in the log.

use std::path::PathBuf;

use serde_json::{Value, json};

use super::{Act, ActRefusal, GRANT_ISSUE_KIND, file_digest};
use crate::authority_log::AuthorityLog;
use crate::grant_body::PrincipalId;
use crate::issuer_chain::Holding;

/// The code a spent, unknown, expired or copied-back token is refused with.
pub const TOKEN_INVALID_CODE: &str = "admission_token_invalid";

/// What the node holds about a key that minted a token, read inside the
/// applier's lock.
#[derive(Debug, Clone)]
pub struct MinterFacts {
    /// The identity the minting key acts for now.
    pub identity: PrincipalId,
    /// Bare fingerprint of the minting key.
    pub key: String,
    /// What the identity holds now, judged live through its own chain.
    pub holdings: Vec<Holding>,
    /// Digest of the minting key's grant file as it stands now.
    pub grant_digest: Option<String>,
}

/// Why the node cannot give the minter's facts.
#[derive(Debug)]
pub enum MinterRefusal {
    /// The minting key no longer acts for the identity that minted the
    /// token, or the token names no minter this node can attribute it to.
    Refused { code: &'static str, detail: String },
    /// The node could not read what it needed (`authority_unavailable`).
    Unavailable(String),
    /// What the claim was worked out against changed before it was judged;
    /// nothing was written and a retry can succeed
    /// (`admission_claim_minter_changed`).
    Changed(String),
}

/// Reads the minter of a token. The node supplies it, because the owner
/// graph and the grants are judged with its trust store.
pub trait TokenMinterJudge {
    /// The minting key's facts; none for a token the node itself minted.
    fn read(&self) -> Result<Option<MinterFacts>, MinterRefusal>;
}

/// One claim of a token, as the handler judged it before the act.
pub struct TokenClaim<'a> {
    token_file: PathBuf,
    token_digest: String,
    expires_at: u64,
    claim_digest: String,
    claim_signature: String,
    minter: &'a dyn TokenMinterJudge,
}

impl<'a> TokenClaim<'a> {
    /// The token file (relative to the app root) and the digest of the bytes
    /// the handler read from it, the token's expiry, the digest the claimant
    /// signed and the signature over it.
    pub fn new(
        token_file: PathBuf,
        token_digest: String,
        expires_at: u64,
        claim_digest: String,
        claim_signature: String,
        minter: &'a dyn TokenMinterJudge,
    ) -> Self {
        Self {
            token_file,
            token_digest,
            expires_at,
            claim_digest,
            claim_signature,
            minter,
        }
    }
}

fn refused(code: &'static str, detail: impl Into<String>) -> ActRefusal {
    ActRefusal::Refused {
        code,
        detail: detail.into(),
    }
}

fn invalid() -> ActRefusal {
    refused(
        TOKEN_INVALID_CODE,
        "invalid or already-used admission token",
    )
}

/// Judge `claim` for `acts`, seal the act with what it rests on, and add the
/// token's removal to its writes.
pub(super) fn judge(
    claim: &TokenClaim<'_>,
    app_root: &std::path::Path,
    log: &AuthorityLog,
    now: u64,
    acts: &mut [Act],
) -> Result<(), ActRefusal> {
    let [act] = acts else {
        return Err(ActRefusal::Failed(anyhow::anyhow!(
            "a token claim is one act"
        )));
    };
    if act.kind != GRANT_ISSUE_KIND {
        return Err(ActRefusal::Failed(anyhow::anyhow!(
            "a token claim writes a grant issue, not {}",
            act.kind
        )));
    }
    let scopes: Vec<String> = act
        .act
        .get("scopes")
        .and_then(Value::as_array)
        .and_then(|scopes| {
            scopes
                .iter()
                .map(|scope| scope.as_str().map(str::to_owned))
                .collect::<Option<Vec<String>>>()
        })
        .filter(|scopes| !scopes.is_empty())
        .ok_or_else(|| {
            ActRefusal::Failed(anyhow::anyhow!("a token claim names the scopes it gives"))
        })?;
    // The token is judged first, so a caller without a live, unspent token
    // learns nothing about its minter.
    if file_digest(&app_root.join(&claim.token_file))?.as_deref()
        != Some(claim.token_digest.as_str())
    {
        return Err(invalid());
    }
    if claim.expires_at < now {
        return Err(invalid());
    }
    let spent = log.entries().iter().any(|entry| {
        entry.envelope.kind == GRANT_ISSUE_KIND
            && entry.body.as_ref().is_some_and(|body| {
                body.act.get("via").and_then(Value::as_str) == Some("token")
                    && body.act.get("token_digest").and_then(Value::as_str)
                        == Some(claim.token_digest.as_str())
            })
    });
    if spent {
        return Err(invalid());
    }
    let minter = claim.minter.read().map_err(|refusal| match refusal {
        MinterRefusal::Refused { code, detail } => refused(code, detail),
        MinterRefusal::Unavailable(detail) => refused(
            "authority_unavailable",
            format!("the token's minter cannot be read: {detail}"),
        ),
        MinterRefusal::Changed(detail) => refused("admission_claim_minter_changed", detail),
    })?;
    let minter_grant = match &minter {
        Some(facts) => {
            if let Err(not_passable) =
                crate::issuer_chain::pass_on_bound_owned(
                    &facts.identity,
                    &facts.holdings,
                    &scopes,
                    None,
                )
            {
                let name = &not_passable.name;
                return Err(refused(
                    not_passable.code(),
                    format!(
                        "{name} is not held, with leave to pass it on, by the key that minted the token now"
                    ),
                ));
            }
            let position = match facts.grant_digest.as_deref() {
                Some(digest) => match log.grant_position(digest)? {
                    Some((seq, hash)) => json!({ "seq": seq, "envelope_hash": hash }),
                    None => Value::Null,
                },
                None => Value::Null,
            };
            json!({
                "key": format!("fp:{}", facts.key),
                "grant_digest": facts.grant_digest,
                "position": position,
            })
        }
        None => Value::Null,
    };
    let Value::Object(map) = &mut act.act else {
        return Err(ActRefusal::Failed(anyhow::anyhow!(
            "a token claim records its act as an object"
        )));
    };
    map.insert("via".to_owned(), json!("token"));
    map.insert("token_digest".to_owned(), json!(claim.token_digest));
    map.insert(
        "claim".to_owned(),
        json!({ "digest": claim.claim_digest, "signature": claim.claim_signature }),
    );
    map.insert("minter_grant".to_owned(), minter_grant);
    // The token goes first and the grant last: the last write settles the
    // act, so the entry's `after` is the grant's digest.
    act.writes.insert(
        0,
        super::FileWrite::remove(claim.token_file.clone(), claim.token_digest.clone()),
    );
    Ok(())
}
