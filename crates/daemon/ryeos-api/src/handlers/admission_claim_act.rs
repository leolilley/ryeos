//! A token claim's grant, written with its authority log entry by the act
//! applier under the token admission: the claim spends the token and writes
//! the grant as one act, judged inside the applier's lock (see
//! `ryeos_node_runtime::act_applier::TokenClaim`).

use std::sync::Arc;

use ryeos_app::state::AppState;
use ryeos_node_runtime::act_applier::{
    Act, Admission, FileWrite, MinterFacts, MinterRefusal, TokenClaim, TokenMinterJudge,
};
use ryeos_node_runtime::condition::Condition;
use ryeos_node_runtime::identity::PrincipalId;

use crate::handler_error::HandlerError;

/// The token's minter as the node holds it now: the key still acts for the
/// identity that minted the token, and what that identity holds. A token
/// the node minted itself names no key.
pub(super) struct NodeMinter {
    pub state: Arc<AppState>,
    pub minted_by: PrincipalId,
    pub minted_key: Option<String>,
    pub scopes: Vec<String>,
    /// The conditions the grant was built with, read before the act; the
    /// minter must still pass exactly these on when the act is judged.
    pub passed: Result<Vec<Condition>, String>,
}

impl TokenMinterJudge for NodeMinter {
    fn read(&self) -> Result<Option<MinterFacts>, MinterRefusal> {
        let state = &*self.state;
        let Some(key) = self.minted_key.as_deref() else {
            let node = super::grant_terms::node_identity(state)
                .map_err(|error| MinterRefusal::Unavailable(format!("{error:?}")))?;
            if self.minted_by != node {
                return Err(MinterRefusal::Refused {
                    code: "admission_token_unbound_minter",
                    detail: "this token was minted before tokens recorded the key that minted them; ask its owner to mint a new token".to_owned(),
                });
            }
            return Ok(None);
        };
        let acts_for_minter = state
            .engine
            .trust_store
            .owner_for(key)
            .is_ok_and(|owner| owner.principal == self.minted_by);
        if !acts_for_minter {
            return Err(MinterRefusal::Refused {
                code: "admission_token_minter_moved",
                detail: format!(
                    "the key that minted this token no longer acts for {}; ask its owner to mint a new token",
                    self.minted_by
                ),
            });
        }
        let bare = key.strip_prefix("fp:").unwrap_or(key);
        // Not found is a key with no grant file; any other failure to read it
        // is not an absent grant and is never recorded as one.
        let grant_path = state
            .config
            .authorized_keys_dir
            .join(format!("{bare}.toml"));
        let grant_digest = match std::fs::read(&grant_path) {
            Ok(bytes) => Some(lillux::cas::sha256_hex(&bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(MinterRefusal::Unavailable(format!(
                    "the minting key's grant cannot be read: {error}"
                )));
            }
        };
        let (identity, holdings) = super::grant_terms::key_live_holdings(state, key)
            .map_err(|error| MinterRefusal::Unavailable(format!("{error:?}")))?;
        let mut carried: Vec<Condition> = Vec::new();
        for name in &self.scopes {
            for condition in ryeos_node_runtime::issuer_chain::conditions_passed_on(&holdings, name)
            {
                if !carried.contains(&condition) {
                    carried.push(condition);
                }
            }
        }
        match &self.passed {
            Ok(built) if *built == carried => {}
            Ok(_) => {
                return Err(MinterRefusal::Changed(
                    "the minter's conditions changed while the claim was worked out; nothing was written"
                        .to_owned(),
                ));
            }
            Err(error) => return Err(MinterRefusal::Unavailable(error.clone())),
        }
        Ok(Some(MinterFacts {
            identity,
            key: bare.to_owned(),
            holdings,
            grant_digest,
        }))
    }
}

/// What a claim writes, worked out by the handler.
pub(super) struct ClaimWrite {
    pub minter: NodeMinter,
    /// The token file, relative to the app root, and the digest it held when
    /// the handler read it.
    pub token_file: std::path::PathBuf,
    pub token_digest: String,
    pub token_expires_at: u64,
    /// What the claimant signed, and the signature over it.
    pub claim_digest: String,
    pub claim_signature: String,
    /// The identity the admitted key acts for.
    pub holder: PrincipalId,
    pub fingerprint: String,
    pub scopes: Vec<String>,
    pub role: String,
    pub expires_at: Option<u64>,
    pub grant: Vec<u8>,
}

/// Spend the token and write the grant as one act, on a blocking thread:
/// the act takes the node's authority-act lock and syncs the log.
pub(super) async fn apply(write: ClaimWrite) -> Result<(), HandlerError> {
    let state = Arc::clone(&write.minter.state);
    tokio::task::spawn_blocking(move || apply_blocking(&state, write))
        .await
        .map_err(|error| HandlerError::Internal(format!("the claim task panicked: {error}")))?
}

fn apply_blocking(state: &AppState, write: ClaimWrite) -> Result<(), HandlerError> {
    let ClaimWrite {
        minter,
        token_file,
        token_digest,
        token_expires_at,
        claim_digest,
        claim_signature,
        holder,
        fingerprint,
        scopes,
        role,
        expires_at,
        grant,
    } = write;
    let target = super::grant_acts::grant_target(state, &fingerprint)?;
    let act = Act {
        kind: ryeos_node_runtime::act_applier::GRANT_ISSUE_KIND.to_owned(),
        actor: holder.clone(),
        subject: Some(holder),
        act: serde_json::json!({
            "service": "admission/claim",
            "key": format!("fp:{fingerprint}"),
            "scopes": scopes,
            "role": role,
            "minted_by": minter.minted_by,
            "expires_at": expires_at,
            "grant_digest": lillux::cas::sha256_hex(&grant),
        }),
        writes: vec![FileWrite::put(target, grant, None)],
    };
    let claim = TokenClaim::new(
        token_file,
        token_digest,
        token_expires_at,
        claim_digest,
        claim_signature,
        &minter,
    );
    super::grant_acts::run(state, Admission::Token(claim), vec![act])?;
    Ok(())
}
