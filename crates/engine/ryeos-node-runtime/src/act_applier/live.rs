//! A live act's admission: the caller of a service the one gate judged, as
//! its handler context recorded the call. The applier judges it again, as
//! its own floor, before anything is staged:
//! 1. the call is a fresh act, a person's own signed request
//!    (`fresh_request_required`);
//! 2. the caller's grant file still holds the bytes the gate judged
//!    (`grant_changed_since_gate`; gone: `capability_missing`);
//! 3. the grant the gate judged still admits each capability the gate
//!    required (`capability_missing`);
//! 4. every grant an issue or renew passes on is one the caller holds now
//!    with `pass_on`, by the handlers' own bound
//!    ([`crate::issuer_chain::pass_on_bound`]), and outlives none of the
//!    caller's own (`issuer_not_holding`, `grant_outlives_issuer`).
//!
//! The entry's `request_digest` is the context's, written by the applier,
//! never by the handler.

use std::path::{Path, PathBuf};

use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use ryeos_runtime::grant_check::{CallerGrant, Proof, Target};
use serde_json::Value;

use super::{Act, ActRefusal, GRANT_ISSUE_KIND, GRANT_RENEW_KIND, file_digest};
use crate::grant_body::PrincipalId;
use crate::issuer_chain::Holding;

/// What a live caller holds now, read when the applier judges the act.
pub struct LiveHolding {
    /// The identity the caller's key acts for.
    pub identity: PrincipalId,
    /// Every capability it holds across its live grants, each passed-on
    /// holding judged against its own issuer.
    pub holdings: Vec<Holding>,
    /// When the caller's own grant stops authenticating; none: it does not
    /// expire.
    pub expires_at: Option<u64>,
}

/// Reads what a live caller holds now. The node supplies it, because the
/// grants are judged with its trust store and roles.
pub trait LiveHoldings {
    fn read(&self) -> Result<LiveHolding, String>;
}

/// The caller of a live act, as the handler context recorded the call.
pub struct LiveAct<'a> {
    grant: CallerGrant,
    required: Vec<String>,
    fresh_act: bool,
    request_digest: Option<String>,
    grant_file: Option<(PathBuf, String)>,
    holdings: &'a dyn LiveHoldings,
}

impl<'a> LiveAct<'a> {
    /// The call as the gate judged it: the grant it judged, its proof (each
    /// capability it required), whether the call is a fresh act, the signed
    /// request's digest, and the caller's grant file with the digest of the
    /// bytes the gate read. Only the handler context makes one, so a handler
    /// states none of these itself.
    pub fn from_gate(
        grant: CallerGrant,
        proof: Option<&Proof>,
        fresh_act: bool,
        request_digest: Option<String>,
        grant_file: Option<(PathBuf, String)>,
        holdings: &'a dyn LiveHoldings,
    ) -> Self {
        let mut required: Vec<String> = Vec::new();
        for clause in proof.map(Proof::clauses).unwrap_or_default() {
            if !required.contains(&clause.required) {
                required.push(clause.required.clone());
            }
        }
        Self {
            grant,
            required,
            fresh_act,
            request_digest,
            grant_file,
            holdings,
        }
    }

    /// The identity the gate judged the call as.
    pub fn identity(&self) -> Option<&PrincipalId> {
        self.grant.identity.as_ref()
    }
}

fn refused(code: &'static str, detail: impl Into<String>) -> ActRefusal {
    ActRefusal::Refused {
        code,
        detail: detail.into(),
    }
}

/// Judge `live` for `acts` and seal each act with the call's request: its
/// `via` is `live` and its `request_digest` the context's.
pub(super) fn judge(live: &LiveAct<'_>, acts: &mut [Act]) -> Result<(), ActRefusal> {
    if !live.fresh_act {
        return Err(refused(
            "fresh_request_required",
            "an authority act is applied only for a person's own signed request, never for a \
             run's callback",
        ));
    }
    let Some(request_digest) = live.request_digest.as_deref() else {
        return Err(refused(
            "fresh_request_required",
            "the call carries no signed request to seal the act with",
        ));
    };
    let Some((grant_file, judged)) = live.grant_file.as_ref() else {
        return Err(refused(
            "capability_missing",
            "the call carries no stored grant for the applier to judge",
        ));
    };
    match file_digest(grant_file).map_err(ActRefusal::Failed)? {
        None => {
            return Err(refused(
                "capability_missing",
                format!(
                    "the caller's grant {} is gone since the gate judged the call",
                    display_name(grant_file)
                ),
            ));
        }
        Some(now) if now != *judged => {
            return Err(refused(
                "grant_changed_since_gate",
                format!(
                    "the caller's grant {} changed after the gate judged the call",
                    display_name(grant_file)
                ),
            ));
        }
        Some(_) => {}
    }
    if live.required.is_empty() {
        return Err(refused(
            "capability_missing",
            "the gate required no capability of the call, so it admits no authority act",
        ));
    }
    let authorizer = Authorizer::new();
    for capability in &live.required {
        authorizer
            .check(
                &live.grant,
                &AuthorizationPolicy::require(capability.as_str()),
                &Target::reachable(),
            )
            .map_err(|refusal| {
                refused(
                    "capability_missing",
                    format!("the caller's grant does not admit {capability}: {refusal}"),
                )
            })?;
    }
    let mut held: Option<LiveHolding> = None;
    for act in acts.iter_mut() {
        if act.kind == GRANT_ISSUE_KIND || act.kind == GRANT_RENEW_KIND {
            let holding = match held.as_ref() {
                Some(holding) => holding,
                None => held.insert(live.holdings.read().map_err(|detail| {
                    ActRefusal::Failed(anyhow::anyhow!(
                        "authority_unavailable: what the caller holds cannot be read: {detail}"
                    ))
                })?),
            };
            judge_pass_on(holding, act)?;
        }
        let Value::Object(map) = &mut act.act else {
            return Err(ActRefusal::Failed(anyhow::anyhow!(
                "a live act records its act as an object"
            )));
        };
        map.insert("via".to_owned(), Value::String("live".to_owned()));
        map.insert(
            "request_digest".to_owned(),
            Value::String(request_digest.to_owned()),
        );
    }
    Ok(())
}

/// The pass-on bound of one issue or renew: the `scopes` it passes on and
/// its `expires_at` (unix seconds; absent or null: it does not expire).
fn judge_pass_on(holding: &LiveHolding, act: &Act) -> Result<(), ActRefusal> {
    let scopes = act
        .act
        .get("scopes")
        .and_then(Value::as_array)
        .and_then(|scopes| {
            scopes
                .iter()
                .map(|scope| scope.as_str().map(str::to_owned))
                .collect::<Option<Vec<String>>>()
        })
        .ok_or_else(|| {
            ActRefusal::Failed(anyhow::anyhow!(
                "a live {} names the scopes it passes on",
                act.kind
            ))
        })?;
    // An issue passes the names on at what the issuer owns, narrowed to the
    // resources the act states; a renewal keeps the grant it renews and is
    // judged as before, at scope any.
    let bound = if act.kind == GRANT_ISSUE_KIND {
        let resources = match act.act.get("resources") {
            None | Some(Value::Null) => None,
            Some(Value::Array(list)) => Some(
                list.iter()
                    .map(|resource| resource.as_str().map(str::to_owned))
                    .collect::<Option<Vec<String>>>()
                    .ok_or_else(|| {
                        ActRefusal::Failed(anyhow::anyhow!(
                            "a live {} names its resources as text",
                            act.kind
                        ))
                    })?,
            ),
            Some(_) => {
                return Err(ActRefusal::Failed(anyhow::anyhow!(
                    "a live {} names its resources as a list",
                    act.kind
                )));
            }
        };
        crate::issuer_chain::pass_on_bound_owned(
            &holding.identity,
            &holding.holdings,
            &scopes,
            resources.as_deref(),
        )
    } else {
        crate::issuer_chain::pass_on_bound(&holding.identity, &holding.holdings, &scopes)
    };
    bound.map_err(|not_passable| {
        refused(not_passable.code(), not_passable.message(&holding.identity))
    })?;
    let expires_at = act.act.get("expires_at").and_then(Value::as_u64);
    if let Some(issuer_expires) = holding.expires_at {
        match expires_at {
            Some(expires) if expires <= issuer_expires => {}
            _ => {
                return Err(refused(
                    "grant_outlives_issuer",
                    format!(
                        "the grant would outlive the caller's own, which ends at \
                         {issuer_expires}"
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn display_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

#[cfg(test)]
#[path = "live_tests.rs"]
mod tests;
