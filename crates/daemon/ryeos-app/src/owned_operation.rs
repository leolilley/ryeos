//! The owner a durable external-content operation is bound to, and a named
//! owner of content such an operation uses, judged by that owner's live grant.
//!
//! An operation records the exact grant generation of its owner (the grant
//! file's digest) when it is bound, and compares it at every later step. At
//! both ends the owner is judged the same way: its key's grant, read as it
//! stands now, must admit the capability of the operation's kind through the
//! one check, with the owner's own identity as the owner of what is acted on
//! and no live request's facts. The capability comes from the operation's
//! kind in code, never from a stored record. Being the configured operator
//! key or an operator signer is not what admits an owner.

use anyhow::{Context as _, bail};

use crate::operator_authority::AdmittedOperatorAuthority;
use crate::state::AppState;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;

/// The kind of a durable external-content operation, or of the record a
/// named owner is read from. Each kind fixes the capability its owner must
/// hold: the capability of the service that binds an operation of the kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnedOperation {
    /// A managed activation, bound by `external-content/activate`.
    ManagedActivation,
    /// A product qualification and its consumer root, bound by
    /// `external-content/launch-product-qualification`.
    ProductQualification,
    /// A content qualification and the testimony of its attester, bound by
    /// `external-content/launch-content-qualification`.
    ContentQualification,
    /// The named owner of the products a selected consumer binds: it must
    /// still hold `external-content/product`, the service by which an owner
    /// reads the products its own key captured. The binder is judged by its
    /// own gate, not by this.
    ProductOwner,
    /// A product capture from a retained producer, and the product build that
    /// accepts it, bound by `external-content/capture-product`.
    ProductCapture,
    /// A guest owner materialization a runtime source is bootstrapped from,
    /// bound by `external-content/bootstrap-runtime-source`.
    GuestOwnerMaterialization,
}

impl OwnedOperation {
    /// The capability an owner of an operation of this kind must hold.
    pub const fn capability(self) -> &'static str {
        match self {
            Self::ManagedActivation => crate::external_content::binding_capability::ACTIVATE,
            Self::ProductQualification => {
                "ryeos.execute.service.external-content/launch-product-qualification"
            }
            Self::ContentQualification => {
                "ryeos.execute.service.external-content/launch-content-qualification"
            }
            Self::ProductOwner => "ryeos.execute.service.external-content/product",
            Self::ProductCapture => "ryeos.execute.service.external-content/capture-product",
            Self::GuestOwnerMaterialization => {
                "ryeos.execute.service.external-content/bootstrap-runtime-source"
            }
        }
    }

    fn subject(self) -> &'static str {
        match self {
            Self::ManagedActivation => "managed activation owner",
            Self::ProductQualification => "product qualification owner",
            Self::ContentQualification => "content qualification owner",
            Self::ProductOwner => "product owner",
            Self::ProductCapture => "product capture owner",
            Self::GuestOwnerMaterialization => "guest owner",
        }
    }
}

/// The bare fingerprint of the key a gated call acts as, once the service
/// gate's proof for this call names `capability`: the capability of the
/// handler that holds the call. A context that carries no such proof (no gate
/// judged it, or the gate judged another service) is refused
/// `gate_proof_required`; whatever other proof it carries is not enough.
pub fn require_gate_admitted(
    context: &crate::handler_context::HandlerContext,
    capability: &str,
) -> anyhow::Result<String> {
    context
        .require_verified()
        .map_err(|error| anyhow::anyhow!(error))?;
    if !context
        .gate_required()
        .iter()
        .any(|required| required == capability)
    {
        let message = format!("this action needs the service gate's proof for `{capability}`");
        return Err(anyhow::Error::new(crate::handler_error::typed_refusal(
            "gate_proof_required",
            403,
            &message,
        ))
        .context(message));
    }
    crate::operator_authority::canonical_key_fingerprint(&context.fingerprint)
}

/// The digest of the owner's current grant, which an operation of `kind`
/// records when it is bound and compares at every later step, once the
/// owner's live grant admits `kind`'s capability. `owner_fingerprint` is the
/// bare fingerprint. A grant that does not admit it is refused with the one
/// check's own code (403); a grant the node cannot read or judge now is
/// refused `owner_authority_unavailable` (503), never admitted.
pub fn owner_grant_digest(
    state: &AppState,
    owner_fingerprint: &str,
    kind: OwnedOperation,
) -> anyhow::Result<String> {
    Ok(owner_authority(state, &format!("fp:{owner_fingerprint}"), kind)?.grant_digest)
}

/// The current authority of the named owner `owner_principal` (`fp:<hex>`)
/// of a record of `kind`: its grant's identity, origin, digest and capability
/// ceiling, once its live grant admits `kind`'s capability. It proves the
/// owner still owns; it does not authorize the caller to act.
pub fn owner_authority(
    state: &AppState,
    owner_principal: &str,
    kind: OwnedOperation,
) -> anyhow::Result<AdmittedOperatorAuthority> {
    let subject = kind.subject();
    let fingerprint = owner_principal
        .strip_prefix("fp:")
        .ok_or_else(|| anyhow::anyhow!("{subject} principal is not canonical"))?;
    if let Err(error) = lillux::crypto::Fingerprint::parse(fingerprint) {
        bail!("{subject} principal is not canonical: {error}");
    }
    judge_owner(state, fingerprint, kind)?;
    let grant = crate::operator_authority::current_grant(state, fingerprint, subject)
        .map_err(|error| unavailable(subject, error))?;
    let origin_site_id = match grant.principal_class {
        AuthorizedKeyPrincipalClass::LocalClient => state.threads.site_id().to_owned(),
        AuthorizedKeyPrincipalClass::RemotePrincipal => {
            grant.configured_origin_site_id.clone().with_context(|| {
                format!("{subject} remote_principal grant has no configured origin site")
            })?
        }
        AuthorizedKeyPrincipalClass::RemoteNode => bail!("{subject} grant cannot be remote_node"),
    };
    let mut scopes = grant.gate_scopes();
    scopes.sort();
    scopes.dedup();
    let authority = AdmittedOperatorAuthority {
        owner_principal: owner_principal.to_owned(),
        origin_site_id,
        principal_class: grant.principal_class,
        grant_digest: grant.source_file_hash,
        scopes,
    };
    authority.validate()?;
    Ok(authority)
}

/// The one check over the owner's live grant for `kind`'s capability, with
/// the identity the key acts for as the owner of what is acted on.
fn judge_owner(state: &AppState, fingerprint: &str, kind: OwnedOperation) -> anyhow::Result<()> {
    use crate::launch_authority::{LaunchInputs, LaunchRefusal, admit_launch};
    use ryeos_engine::trust::OwnerRefusal;
    use ryeos_runtime::grant_check::Owner;
    let subject = kind.subject();
    let capability = kind.capability();
    let owner = match state.engine.trust_store.owner_for(fingerprint) {
        Ok(owner) => Owner::Known(owner.principal),
        Err(refusal @ (OwnerRefusal::Unavailable | OwnerRefusal::ChainCorrupt { .. })) => {
            return Err(unavailable(
                subject,
                anyhow::anyhow!("{}: {refusal}", refusal.code()),
            ));
        }
        Err(_) => Owner::NoneDeclared,
    };
    admit_launch(
        state,
        &LaunchInputs {
            acting_principal: format!("fp:{fingerprint}"),
            capabilities: vec![capability.to_owned()],
            owner: Ok(owner),
            request_facts: None,
        },
    )
    .map_err(|refusal| match refusal {
        LaunchRefusal::Refused { code, message } => {
            let message =
                format!("the {subject} `fp:{fingerprint}` does not hold `{capability}`: {message}");
            anyhow::Error::new(crate::handler_error::typed_refusal(code, 403, &message))
                .context(message)
        }
        LaunchRefusal::Unavailable(cause) => unavailable(subject, anyhow::anyhow!(cause)),
    })
}

/// The node could not read or judge the owner's grant now: a later attempt
/// may succeed, so it is never a refusal of the owner and never admits.
fn unavailable(subject: &str, cause: anyhow::Error) -> anyhow::Error {
    let message = format!("the {subject}'s grant cannot be judged now: {cause:#}");
    anyhow::Error::new(crate::handler_error::typed_refusal(
        "owner_authority_unavailable",
        503,
        &message,
    ))
    .context(message)
}

#[cfg(test)]
#[path = "owned_operation_tests.rs"]
mod tests;
