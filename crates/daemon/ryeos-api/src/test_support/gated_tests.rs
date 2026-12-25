//! The fixture that leaves a context as the service gate does.

/// `context` as the service gate leaves it for a call that required
/// `capability`: a fresh signed request by a key whose stored grant file is
/// the one the gate read, judged as the identity the key acts for.
pub fn gated(
    state: &ryeos_app::state::AppState,
    context: crate::handler_context::HandlerContext,
    capability: &str,
) -> crate::handler_context::HandlerContext {
    let key = context
        .fingerprint
        .strip_prefix("fp:")
        .unwrap_or(&context.fingerprint)
        .to_owned();
    let identity = state
        .engine
        .trust_store
        .owner_for(&key)
        .map(|owner| owner.principal);
    let mut grant = ryeos_runtime::grant_check::CallerGrant::at_gate(None, &context.scopes);
    grant.identity = identity.ok();
    grant
        .entries
        .push(ryeos_runtime::grant_check::GrantEntry::any(
            capability,
            ryeos_runtime::grant_check::EntrySource::Direct,
        ));
    let judged = ryeos_app::test_support_grants::judged_at_scope_any(
        context.clone().with_caller_grant(Some(grant.clone())),
        capability,
    );
    let proof = judged.gate_proof.clone().expect("the gate admits the call");
    let digest = context
        .signed_request_digest
        .clone()
        .unwrap_or_else(|| "b".repeat(64));
    // A caller with no stored grant reaches the applier with none, which
    // refuses it.
    let stored = std::fs::read(state.config.authorized_keys_dir.join(format!("{key}.toml"))).ok();
    super::start_authority_log(state);
    let mut context = context
        .with_caller_grant(Some(grant.clone()))
        .with_gate_grant(grant)
        .with_gate_proof(proof)
        .with_signed_request_digest(Some(digest))
        .with_fresh_act(true);
    context.authenticated_grant_authority =
        stored.map(
            |stored| ryeos_engine::principal_contract::AuthenticatedGrantAuthority {
                principal_grant_hash: lillux::cas::sha256_hex(&stored),
                forwarding: None,
            },
        );
    context
}
