//! Envelope checks: who signed a request and whether they may ask for it.
//!
//! The order is fixed. The node fingerprint comes first, then the signer's
//! grant, read from disk afresh for every request, then the signature. Then
//! the one check judges the grant for the operation's exact scope, then the
//! delivery rule and the authority-bearing rule, the request's time window,
//! and its schema.
//!
//! Every signer, the node's operator included, acts by its stored grant. The
//! check reads only the grant's direct capabilities: offline operations are
//! judged before the node's bundles are read, so no role gives one. A signer
//! on the node's own machine names no grant digest and is judged against its
//! grant as it stands; a remote operator names the digest and origin site of
//! the grant it signed under, and is verified here directly against them.
//! That is deliberately not the online admission path, which needs a
//! forwarding proof an offline document cannot carry.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use lillux::crypto::PublicKey;
use ryeos_engine::roots::RuntimeRoot;
use ryeos_node_runtime::identity::{
    AuthorizedKeyPrincipalClass, NodeIdentity, VerifiedAuthorizedKeyGrant,
    load_verified_authorized_key, matches_only_by_wildcard,
};

use super::contract::{
    CLOCK_SKEW_ALLOWANCE_SECS, Refusal, RefusalReason, RequestBody, SignedRequest,
};
use super::facts::MANDATORY_FACTS;
use super::table::{OperationSpec, lookup, operations};

/// Where the node's authorized-key grants live. The node's bootstrap
/// configuration may name another directory; when it can be read it wins,
/// and when it cannot, the default location is used so that the grants of a
/// node with broken configuration can still be examined and replaced.
pub fn authorized_keys_dir(app_root: &Path) -> PathBuf {
    ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
        app_root: Some(app_root.to_path_buf()),
        ..Default::default()
    })
    .map(|config| config.authorized_keys_dir)
    .unwrap_or_else(|_| RuntimeRoot::new(app_root.to_path_buf()).authorized_keys_dir())
}

/// The fingerprint and public key of the local operator, read from the node's
/// public operator records: the node never holds the operator's private key.
/// `Ok(None)` when the node has no operator genesis yet; an error when the
/// records are there and do not verify.
pub fn local_operator(app_root: &Path) -> anyhow::Result<Option<(String, PublicKey)>> {
    let genesis = RuntimeRoot::new(app_root.to_path_buf()).operator_genesis_path();
    if lillux::inspect_optional_entry_no_follow(&genesis)?.is_none() {
        return Ok(None);
    }
    let operator = ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(app_root)?;
    Ok(Some((
        operator.fingerprint().to_owned(),
        operator.verifying_key().clone(),
    )))
}

pub struct Envelope<'a> {
    pub app_root: &'a Path,
    pub node: &'a NodeIdentity,
    /// Unix seconds, from the caller's Lillux clock.
    pub now: u64,
    /// Check the request's time window. A continuation of an application that
    /// began inside its window is not checked against the clock again.
    pub enforce_clock: bool,
    /// The request arrived on this node's own machine, as the writer of the
    /// inbox recorded it. The grant's `local_socket` conditions are judged
    /// against it; the signed request never says.
    pub arrived_local: bool,
    /// The limits the node's init completion records; `None` refuses every
    /// request typed.
    pub limits: Option<ryeos_node_runtime::offline_limits::OfflineLimits>,
}

fn refuse<T>(reason: RefusalReason, detail: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::new(reason, detail))
}

/// The envelope's refusal for what the one check answered about `spec`.
fn offline_refusal(
    spec: &OperationSpec,
    refusal: ryeos_node_runtime::offline_admission::OfflineRefusal,
) -> Refusal {
    use ryeos_node_runtime::offline_admission::OfflineRefusal;
    match refusal {
        OfflineRefusal::Condition(unmet) => Refusal::new(
            RefusalReason::ConditionUnmet,
            format!("{}: `{}`: {unmet}", unmet.code(), spec.id),
        ),
        // An entry that names the capability but whose condition the request
        // does not meet: the same refusal as a grant-level condition.
        OfflineRefusal::Refused { code, detail } if code == "condition_unmet" => Refusal::new(
            RefusalReason::ConditionUnmet,
            format!("{code}: `{}`: {detail}", spec.id),
        ),
        OfflineRefusal::Refused { code, detail } => Refusal::new(
            RefusalReason::ScopeNotGranted,
            format!(
                "{code}: the grant does not give `{}` (operation `{}`): {detail}",
                spec.scope(),
                spec.id
            ),
        ),
        OfflineRefusal::Unavailable(cause) => Refusal::retryable(
            RefusalReason::ScopeNotGranted,
            format!(
                "authority_unavailable: the signer's grant cannot be judged for `{}`: {cause}",
                spec.id
            ),
        ),
    }
}

/// The authority-bearing operations this node's signed policy lets a remote
/// operator request. Read only when a remote signer asks for one; a policy
/// that cannot be read delegates nothing.
fn delegated_remote_operations(app_root: &Path) -> anyhow::Result<BTreeSet<String>> {
    // A node with no policy generation at all delegates nothing; one whose
    // generation is there and cannot be read is an error, which the caller
    // treats as a failed read to retry, not as a refusal.
    if lillux::inspect_optional_entry_no_follow(
        &ryeos_node_runtime::node_policy::generation::policy_directory(app_root),
    )?
    .is_none()
    {
        return Ok(BTreeSet::new());
    }
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)?;
    let snapshot = ryeos_node_runtime::node_policy::load_snapshot(
        app_root,
        &trust,
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
    )?;
    Ok(
        ryeos_node_runtime::node_policy::sections::maintenance::remote_offline_operations(
            &snapshot,
        )?
        .into_iter()
        // A delegation covers only what the table marks authority-bearing; an
        // operation that needs the machine is still refused a remote request
        // by its entry's `local_socket` condition.
        .filter(|id| lookup(id).is_some_and(|s| s.authority_bearing))
        .collect(),
    )
}

impl Envelope<'_> {
    /// Admit the request or say why not. The checks run in the order the
    /// module states.
    pub fn check(&self, request: &SignedRequest) -> Result<(), Refusal> {
        let body = &request.body;
        let Some(limits) = self.limits else {
            return Err(super::limits::unconfigured());
        };
        if body.node_fingerprint != self.node.fingerprint() {
            return refuse(
                RefusalReason::WrongNode,
                format!(
                    "the request is for node {}, this node is {}",
                    body.node_fingerprint,
                    self.node.fingerprint()
                ),
            );
        }
        let grant = self.admit_signer(request)?;
        let Some(spec) = lookup(&body.operation) else {
            return refuse(
                RefusalReason::UnknownOperation,
                format!("this node has no operation `{}`", body.operation),
            );
        };
        // The one check, on the grant's direct capabilities. Wildcards never
        // satisfy an offline scope: the exact scope must be named.
        ryeos_node_runtime::offline_admission::judge_offline_signer(
            self.app_root,
            &authorized_keys_dir(self.app_root),
            self.node,
            self.now,
            &grant,
            &spec.scope(),
            self.arrived_local,
        )
        .map_err(|refusal| offline_refusal(spec, refusal))?;
        if grant.principal_class == AuthorizedKeyPrincipalClass::RemotePrincipal {
            // A remote operator signs on another machine. What needs the
            // machine is judged by the grant's own condition above.
            if spec.authority_bearing {
                match delegated_remote_operations(self.app_root) {
                    Ok(delegated) if delegated.contains(spec.id) => {}
                    Ok(_) => {
                        return refuse(
                            RefusalReason::NotDelegable,
                            format!(
                                "`{}` is authority-bearing and this node's signed profile does not delegate it to remote operators",
                                spec.id
                            ),
                        );
                    }
                    Err(error) => {
                        return Err(Refusal::retryable(
                            RefusalReason::NotDelegable,
                            format!(
                                "`{}` is authority-bearing and the node's signed policy cannot be read to find a delegation: {error:#}",
                                spec.id
                            ),
                        ));
                    }
                }
            }
        }
        if self.enforce_clock {
            self.check_time(body, limits.max_request_lifetime_secs)?;
        }
        check_shape(spec, body)
    }

    /// The signer's grant, verified against the request's signature and, for
    /// a remote operator, against the grant it was signed under.
    pub(super) fn admit_signer(
        &self,
        request: &SignedRequest,
    ) -> Result<VerifiedAuthorizedKeyGrant, Refusal> {
        let body = &request.body;
        let directory = authorized_keys_dir(self.app_root);
        let grant =
            match load_verified_authorized_key(&body.signer_fingerprint, &directory, self.node) {
                Ok(Some(grant)) => grant,
                Ok(None) => {
                    return refuse(
                        RefusalReason::UnknownSigner,
                        format!("{} holds no grant on this node", body.signer_fingerprint),
                    );
                }
                Err(error) => {
                    return Err(Refusal::retryable(
                        RefusalReason::UnknownSigner,
                        format!("the signer's grant cannot be verified: {error:#}"),
                    ));
                }
            };
        // Never a remote node: a key on this machine or a remote operator.
        let remote = match grant.principal_class {
            AuthorizedKeyPrincipalClass::LocalClient => false,
            AuthorizedKeyPrincipalClass::RemotePrincipal => true,
            _ => {
                return refuse(
                    RefusalReason::SignerClassNotPermitted,
                    format!(
                        "a `{}` grant may not sign offline operations",
                        grant.principal_class.as_str()
                    ),
                );
            }
        };
        request
            .verify_signature(&grant.public_key)
            .map_err(|e| Refusal::new(RefusalReason::BadSignature, format!("{e:#}")))?;
        if !remote {
            // A signer on this machine is judged against its grant as it
            // stands; it names no grant and no origin site.
            if body.signer_grant_digest.is_some() || body.signer_origin_site_id.is_some() {
                return refuse(
                    RefusalReason::OriginMismatch,
                    "a signer on this node's own machine names no grant digest or origin site",
                );
            }
            return Ok(grant);
        }
        let Some(signed_under) = &body.signer_grant_digest else {
            return refuse(
                RefusalReason::GrantChanged,
                "a remote operator's request names the grant it was signed under",
            );
        };
        if *signed_under != grant.source_file_hash {
            return refuse(
                RefusalReason::GrantChanged,
                "the signer's grant on this node is not the one the request was signed under",
            );
        }
        let configured = grant.configured_origin_site_id.clone().unwrap_or_default();
        if body.signer_origin_site_id.as_deref() != Some(configured.as_str()) {
            return refuse(
                RefusalReason::OriginMismatch,
                "the request names another origin site than the grant is bound to",
            );
        }
        Ok(grant)
    }

    fn check_time(&self, body: &RequestBody, max_lifetime_secs: u64) -> Result<(), Refusal> {
        body.validate_lifetime(max_lifetime_secs)
            .map_err(|e| Refusal::new(RefusalReason::InvalidLifetime, format!("{e:#}")))?;
        let not_after = body
            .not_after()
            .map_err(|e| Refusal::new(RefusalReason::InvalidLifetime, format!("{e:#}")))?;
        let issued_at = body
            .issued_at()
            .map_err(|e| Refusal::new(RefusalReason::InvalidLifetime, format!("{e:#}")))?;
        if self.now > not_after.unix_secs() {
            return refuse(
                RefusalReason::Expired,
                format!("the request expired at {}", body.not_after),
            );
        }
        if issued_at.unix_secs() > self.now.saturating_add(CLOCK_SKEW_ALLOWANCE_SECS) {
            return refuse(
                RefusalReason::FromTheFuture,
                format!(
                    "the request was issued at {}, after this node's clock",
                    body.issued_at
                ),
            );
        }
        Ok(())
    }
}

/// Arguments, input slots, pinned facts and pinned results against the
/// operation's compiled schema.
fn check_shape(spec: &OperationSpec, body: &RequestBody) -> Result<(), Refusal> {
    (spec.validate_request)(body)
        .map_err(|e| Refusal::new(RefusalReason::InvalidArguments, format!("{e:#}")))?;
    for slot in body.inputs.keys() {
        if spec.slot(slot).is_none() {
            return refuse(
                RefusalReason::InvalidInputs,
                format!("`{}` has no input slot `{slot}`", spec.id),
            );
        }
    }
    for slot in spec.inputs.iter().filter(|slot| slot.required) {
        if !body.inputs.contains_key(slot.name) {
            return refuse(
                RefusalReason::InvalidInputs,
                format!("`{}` requires the input `{}`", spec.id, slot.name),
            );
        }
    }
    let wanted: BTreeSet<&str> = MANDATORY_FACTS
        .iter()
        .chain(spec.preconditions)
        .copied()
        .collect();
    let pinned: BTreeSet<&str> = body.precondition.keys().map(String::as_str).collect();
    if wanted != pinned {
        return refuse(
            RefusalReason::PreconditionFailed,
            format!(
                "`{}` pins the facts {wanted:?}; the request pins {pinned:?}",
                spec.id
            ),
        );
    }
    for fact in body.expected_result.keys() {
        if !spec.expected_result.contains(&fact.as_str()) {
            return refuse(
                RefusalReason::ExpectedResultMismatch,
                format!("`{}` cannot report the result fact `{fact}`", spec.id),
            );
        }
    }
    for fact in spec.required_expected_result {
        if !body.expected_result.contains_key(*fact) {
            return refuse(
                RefusalReason::ExpectedResultMismatch,
                format!(
                    "`{}` requires the request to pin the result fact `{fact}`",
                    spec.id
                ),
            );
        }
    }
    Ok(())
}

/// A grant that would have satisfied an offline scope under ordinary
/// wildcard matching, and the operations it would have reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WildcardGrant {
    pub fingerprint: String,
    pub operations: Vec<&'static str>,
}

/// Grants whose wildcard scopes would match offline operations. The node
/// reports them at each startup; they carry no offline power. The local
/// operator's own grant is left out: the operator signs offline operations by
/// holding the key on this node's volume, not through any grant.
pub fn wildcard_only_grants(app_root: &Path, node: &NodeIdentity) -> Vec<WildcardGrant> {
    let operator = local_operator(app_root)
        .ok()
        .flatten()
        .map(|(fingerprint, _)| fingerprint);
    let directory = authorized_keys_dir(app_root);
    let Ok(Some(pinned)) = lillux::PinnedDirectory::open(&directory) else {
        return Vec::new();
    };
    let Ok(entries) = pinned.entries_no_follow_bounded(4096) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries {
        let Some(name) = entry.name.to_str() else {
            continue;
        };
        let Some(fingerprint) = name.strip_suffix(".toml") else {
            continue;
        };
        if operator.as_deref() == Some(fingerprint) {
            continue;
        }
        let Ok(Some(grant)) = load_verified_authorized_key(fingerprint, &directory, node) else {
            continue;
        };
        let reached: Vec<&'static str> = operations()
            .iter()
            .filter(|spec| matches_only_by_wildcard(&grant.gate_scopes(), &spec.scope()))
            .map(|spec| spec.id)
            .collect();
        if !reached.is_empty() {
            found.push(WildcardGrant {
                fingerprint: fingerprint.to_owned(),
                operations: reached,
            });
        }
    }
    found
}
