//! `identity/principal-record/extend` — a member extends their own pinned
//! principal record, and the node pins the extension.
//!
//! The operator's act is the membership class that says
//! `record_self_extension: allowed`, given once; the node's act is the pin.
//! Nothing in the request is trusted as given. The node pins an extension of a
//! record it already pins, and only when:
//!
//! - the extension verifies from the record's inception;
//! - the caller's key is an active key of the pinned record before the
//!   extension, so it speaks for the principal (the operator's key does not
//!   speak for a member's principal);
//! - the caller's membership class allows self-extension;
//! - the extension extends the pinned head (a fork is refused and never
//!   pinned) and adds at least one event;
//! - an extension that adds a key leaves no more active keys than the class's
//!   `enrolled_keys`.
//!
//! A self-extension never replaces a pin: it only appends to the head already
//! pinned, and a principal the node does not pin is refused (answered as not
//! speaking for it, so a caller learns nothing about which principals the
//! node pins). The first pin of a principal and any re-pin stay the
//! operator's act with its expected head.
//!
//! Pinning a retire or revoke ends the stopped key's grants in the same step:
//! a revoke ends the grants the key issued too, a retire leaves them. A
//! browser session bound to a key reads that key's grant on every request, so
//! it ends at its next request. Every refusal is typed and writes nothing.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_engine::trust::{
    PrincipalKeyState, PrincipalPinEntry, PrincipalPinRefusal, PrincipalRecord,
    VerifiedPrincipalRecord, check_principal_extension, extend_principal_pin_swapping,
    load_principal_pins, require_active_record_key,
};
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node::signer_grants::{SignerGrantsEnded, SignerStop, end_signer_grants};
use ryeos_node_runtime::node_policy::sections::membership::{
    MembershipPolicy, RecordSelfExtension,
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// `pid:v1:<hex>` of the principal whose record is extended.
    pub principal: String,
    /// The full extended record: its inception and every event, the new ones
    /// last.
    pub record: PrincipalRecord,
}

/// What a retire or revoke means for statements the key signed before it,
/// stated in the receipt.
const REVOKED_PAST_SIGNATURES: &str =
    "statements this key signed stand only for digests the record vouches for";
const RETIRED_PAST_SIGNATURES: &str = "statements this key signed before it was retired stand";
/// What a retire or revoke does to the key's grants and sessions.
const ENDED_NOTE: &str =
    "grants ended in this step; sessions bound to the key end at their next request";

fn refuse(refusal: PrincipalPinRefusal) -> HandlerError {
    let status = match &refusal {
        PrincipalPinRefusal::Malformed(_) | PrincipalPinRefusal::Record(_) => 400,
        PrincipalPinRefusal::Behind { .. }
        | PrincipalPinRefusal::RecordFork { .. }
        | PrincipalPinRefusal::Revoked { .. }
        | PrincipalPinRefusal::ExtendNothingNew => 409,
        // An unpinned principal is answered as one the caller does not speak
        // for: the refusal is no oracle for which principals the node pins.
        PrincipalPinRefusal::Unknown { .. } => return not_speaking(),
        PrincipalPinRefusal::ExtendNotSpeaking { .. }
        | PrincipalPinRefusal::ExtendKeyNotActive { .. }
        | PrincipalPinRefusal::ExtendOverQuota { .. } => 403,
        PrincipalPinRefusal::Invalid { .. } | PrincipalPinRefusal::Store(_) => {
            return HandlerError::Internal(refusal.to_string());
        }
    };
    typed_refusal(refusal.code(), status, refusal.to_string())
}

fn not_speaking() -> HandlerError {
    typed_refusal(
        "principal_extend_not_speaking",
        403,
        "the key that signed this request is not an active key of a record this node pins for \
         that principal, so it does not speak for it",
    )
}

/// The record pinned for `principal`, refused unless the caller's key is an
/// active key of it. This is the judgement that the caller speaks for the
/// principal: it reads the pinned record, never the submitted one.
fn require_pinned_record_key(
    pins: &[PrincipalPinEntry],
    principal: &str,
    caller: &str,
) -> HandlerResult<VerifiedPrincipalRecord> {
    let pinned = pins
        .iter()
        .find(|entry| entry.principal.to_string() == principal)
        .ok_or_else(not_speaking)?;
    require_active_record_key(&pinned.record, caller).map_err(refuse)?;
    Ok(pinned.record.clone())
}

/// Every key the extension stops that the pinned record did not already stop
/// the same way, with how it was stopped.
fn newly_stopped(
    previous: &VerifiedPrincipalRecord,
    extended: &VerifiedPrincipalRecord,
) -> Vec<(String, PrincipalKeyState)> {
    extended
        .keys()
        .filter(|(fp, state)| {
            *state != PrincipalKeyState::Active && previous.key_state(fp) != Some(*state)
        })
        .map(|(fp, state)| (fp.to_owned(), state))
        .collect()
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    let verified = req
        .record
        .verify()
        .map_err(|error| refuse(PrincipalPinRefusal::Record(error)))?;
    if verified.principal().to_string() != req.principal {
        return Err(typed_refusal(
            "principal_extend_principal_mismatch",
            400,
            "the submitted record belongs to another principal than the one named",
        ));
    }
    let request_digest = ctx.signed_request_digest.clone().ok_or_else(|| {
        typed_refusal(
            "principal_extend_unsigned_request",
            400,
            "a record extension is accepted only on a signed request",
        )
    })?;
    let app_root = state.config.app_root.as_path();
    let node_key = state.identity.signing_key();
    let pins = load_principal_pins(app_root, &node_key.verifying_key()).map_err(refuse)?;
    let pinned = require_pinned_record_key(&pins, &req.principal, &ctx.fingerprint)?;

    // The caller's own class says whether the node may extend its record.
    let class_id = ctx.member_class.as_deref().ok_or_else(|| {
        typed_refusal(
            "principal_extend_not_member",
            403,
            "only a member whose class allows record self-extension may extend a record",
        )
    })?;
    let policy = state
        .node_policy
        .require::<MembershipPolicy>()
        .map_err(|error| HandlerError::Internal(format!("load membership policy: {error:#}")))?;
    let class = policy.classes.get(class_id).ok_or_else(|| {
        typed_refusal(
            "membership_class_unknown",
            403,
            format!("class `{class_id}` is not a class of the membership policy"),
        )
    })?;
    if class.record_self_extension != RecordSelfExtension::Allowed {
        return Err(typed_refusal(
            "principal_extend_not_allowed",
            403,
            format!("membership class `{class_id}` does not allow record self-extension"),
        ));
    }
    let quota = class.quotas.enrolled_keys;

    // Judge the whole extension before any grant ends, so a refusal changes
    // nothing.
    check_principal_extension(&pinned, &verified, &ctx.fingerprint, quota).map_err(refuse)?;

    // The pin lock is held across: judging the new pins, ending the stopped
    // keys' grants, writing the pin, and swapping it into the live trust view.
    // A refusal at any step before the write changes nothing; a stop after
    // the write is covered by the start-time load of the pin store.
    let operator = ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(app_root)
        .map_err(|error| HandlerError::Internal(format!("load configured operator: {error:#}")))?;
    let mut ended = SignerGrantsEnded {
        revoked: Vec::new(),
        operator_grant_ended: false,
    };
    // The keys the extension stops, worked out from the pinned and extended
    // records the engine passes in under the pin lock.
    let mut stopped: Vec<(String, PrincipalKeyState)> = Vec::new();
    let view = state.engine.trust_store.principal_pin_view();
    let outcome = extend_principal_pin_swapping(
        app_root,
        node_key,
        &req.record,
        &ctx.fingerprint,
        quota,
        &request_digest,
        view.as_ref(),
        |previous, extended| {
            stopped = newly_stopped(previous, extended);
            for (fp, key_state) in &stopped {
                let stop = match key_state {
                    PrincipalKeyState::Retired => SignerStop::Retired,
                    _ => SignerStop::Revoked,
                };
                let result = end_signer_grants(
                    &state.config.authorized_keys_dir,
                    &state.identity,
                    fp.strip_prefix("fp:").unwrap_or(fp),
                    stop,
                    operator.fingerprint(),
                    &request_digest,
                )
                .map_err(|error| format!("end the grants of {fp}: {error:#}"))?;
                ended.revoked.extend(result.revoked);
                ended.operator_grant_ended |= result.operator_grant_ended;
            }
            Ok(())
        },
    )
    .map_err(refuse)?;

    let added: Vec<Value> = outcome
        .report
        .added_events
        .iter()
        .map(|event| {
            Ok(json!({
                "seq": event.seq,
                "kind": serde_json::to_value(event.kind)?,
                "subject": event.subject,
            }))
        })
        .collect::<Result<_, serde_json::Error>>()?;
    let keys: Vec<Value> = outcome
        .report
        .keys
        .iter()
        .map(|(fp, key_state)| {
            json!({
                "fp": fp,
                "state": ryeos_node::offline_operation::handlers::principal_key_state_name(*key_state),
            })
        })
        .collect();
    let stopped_keys: Vec<Value> = stopped
        .iter()
        .map(|(fp, key_state)| {
            let revoked = *key_state == PrincipalKeyState::Revoked;
            json!({
                "fingerprint": fp,
                "stop": if revoked { "revoked" } else { "retired" },
                "grants_and_sessions": ENDED_NOTE,
                "past_signatures": if revoked {
                    REVOKED_PAST_SIGNATURES
                } else {
                    RETIRED_PAST_SIGNATURES
                },
            })
        })
        .collect();
    let mut receipt = json!({
        "principal": outcome.pinned.record.principal().to_string(),
        "head_seq": outcome.pinned.record.head_seq(),
        "head_digest": outcome.pinned.record.head_digest(),
        "submitted_by": ctx.fingerprint,
        "added_events": added,
        "keys": keys,
        "stopped_keys": stopped_keys,
    });
    if let (Some(receipt), Value::Object(grants)) = (receipt.as_object_mut(), ended.to_receipt()) {
        receipt.extend(grants);
    }
    Ok(receipt)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:identity/principal-record/extend",
    endpoint: "identity.principal-record.extend",
    availability: ServiceAvailability::Both,
    required_caps: &["ryeos.execute.service.identity/principal-record/extend"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use lillux::crypto::SigningKey;
    use ryeos_engine::trust::{
        PrincipalEventKind, load_principal_pins as load_pins, principal_record_for_tests,
        write_principal_pin,
    };
    use ryeos_node_runtime::identity::{
        AuthorizedBy, AuthorizedKeyError, AuthorizedKeyPrincipalClass, GrantExpiry,
    };

    const CAP: &str = "ryeos.execute.service.identity/principal-record/extend";
    const ADD: PrincipalEventKind = PrincipalEventKind::AddKey;
    const REVOKE: PrincipalEventKind = PrincipalEventKind::RevokeKey;
    const RETIRE: PrincipalEventKind = PrincipalEventKind::RetireKey;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn fingerprint(key: &SigningKey) -> String {
        lillux::signature::compute_fingerprint(&key.verifying_key())
    }

    fn fixture(allowed: bool) -> (Box<dyn std::any::Any>, Arc<AppState>) {
        let (tmp, owner, mut state) = crate::test_support::build_test_state();
        ryeos_app::membership_test_support::set_membership_classes_allowing_record_self_extension(
            &mut state,
            &[("guest", &[CAP], &["surface:ryeos/ui/member-home"])],
            if allowed { &["guest"] } else { &[] },
        );
        (Box::new((owner, tmp)), Arc::new(state))
    }

    fn context(key: &SigningKey, class: Option<&str>) -> HandlerContext {
        HandlerContext::new_with_authority(
            format!("fp:{}", fingerprint(key)),
            vec![CAP.to_owned()],
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        )
        .with_member_class(class.map(str::to_owned))
        .with_signed_request_digest(Some("d".repeat(64)))
    }

    fn record(
        events: &[(PrincipalEventKind, &SigningKey, &SigningKey)],
    ) -> ryeos_engine::trust::PrincipalRecord {
        principal_record_for_tests(&key(1), events)
    }

    fn pin(state: &AppState, record: &ryeos_engine::trust::PrincipalRecord) {
        write_principal_pin(
            &state.config.app_root,
            state.identity.signing_key(),
            record,
            &"a".repeat(64),
        )
        .unwrap();
    }

    fn request(record: &ryeos_engine::trust::PrincipalRecord) -> Request {
        Request {
            principal: record.principal.clone(),
            record: record.clone(),
        }
    }

    fn pinned_head(state: &AppState) -> Option<String> {
        load_pins(
            &state.config.app_root,
            &state.identity.signing_key().verifying_key(),
        )
        .unwrap()
        .first()
        .map(|entry| entry.record.head_digest().to_owned())
    }

    fn refusal_code(error: HandlerError) -> String {
        match error {
            HandlerError::Structured { code, .. } => code,
            other => panic!("expected a typed refusal, got {other:?}"),
        }
    }

    fn issue(state: &AppState, key: &SigningKey) -> String {
        let public = key.verifying_key();
        let fp = fingerprint(key);
        let granted_by = format!("fp:{}", "a".repeat(64));
        ryeos_node_runtime::identity::create_authorized_key_toml(
            &state.config.authorized_keys_dir,
            &fp,
            &base64::engine::general_purpose::STANDARD.encode(public.as_bytes()),
            &[CAP.to_owned()],
            "member key",
            &granted_by,
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms {
                expires_at: GrantExpiry::At(4_000_000_000),
                offline_constraints: Vec::new(),
                authorized_by: AuthorizedBy::principal_request(&granted_by, None),
            },
            state.identity.signing_key(),
        )
        .unwrap();
        fp
    }

    fn grant_state_is_revoked(state: &AppState, fp: &str) -> bool {
        // The read a key-bound browser session makes on every request: a
        // revoked grant is what ends the session.
        match ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
            fp,
            &state.config.authorized_keys_dir,
            &state.identity,
        ) {
            Err(error) => matches!(
                error.downcast_ref::<AuthorizedKeyError>(),
                Some(AuthorizedKeyError::Revoked { .. })
            ),
            Ok(_) => false,
        }
    }

    #[tokio::test]
    async fn principal_record_extend_by_an_active_key_is_accepted_under_allowed() {
        let (_guard, state) = fixture(true);
        let (k2, k3) = (key(2), key(3));
        pin(&state, &record(&[(ADD, &key(1), &k2)]));
        let extended = record(&[(ADD, &key(1), &k2), (ADD, &k2, &k3)]);
        let receipt = handle(
            request(&extended),
            context(&k2, Some("guest")),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(receipt["head_seq"], 2);
        assert_eq!(receipt["submitted_by"], format!("fp:{}", fingerprint(&k2)));
        assert_eq!(receipt["added_events"][0]["kind"], "add_key");
        assert_eq!(receipt["stopped_keys"], json!([]));
        assert_eq!(
            pinned_head(&state).as_deref(),
            Some(extended.verify().unwrap().head_digest())
        );
    }

    #[tokio::test]
    async fn principal_record_extend_is_refused_under_not_allowed() {
        let (_guard, state) = fixture(false);
        let (k2, k3) = (key(2), key(3));
        pin(&state, &record(&[(ADD, &key(1), &k2)]));
        let before = pinned_head(&state);
        let extended = record(&[(ADD, &key(1), &k2), (ADD, &k2, &k3)]);
        let error = handle(
            request(&extended),
            context(&k2, Some("guest")),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(refusal_code(error), "principal_extend_not_allowed");
        assert_eq!(pinned_head(&state), before, "a refusal writes nothing");
    }

    #[tokio::test]
    async fn principal_record_extend_is_refused_for_a_key_not_in_the_record() {
        let (_guard, state) = fixture(true);
        let (k2, k3, stranger) = (key(2), key(3), key(50));
        pin(&state, &record(&[(ADD, &key(1), &k2)]));
        let before = pinned_head(&state);
        let extended = record(&[(ADD, &key(1), &k2), (ADD, &k2, &k3)]);
        let error = handle(
            request(&extended),
            context(&stranger, Some("guest")),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(refusal_code(error), "principal_extend_not_speaking");
        assert_eq!(pinned_head(&state), before);
    }

    #[tokio::test]
    async fn principal_record_extend_refuses_a_fork() {
        let (_guard, state) = fixture(true);
        let (k2, k3, k4) = (key(2), key(3), key(4));
        pin(&state, &record(&[(ADD, &key(1), &k2)]));
        let before = pinned_head(&state);
        let forked = record(&[(ADD, &key(1), &k3), (ADD, &k3, &k4)]);
        let error = handle(request(&forked), context(&k2, Some("guest")), state.clone())
            .await
            .unwrap_err();
        assert_eq!(refusal_code(error), "principal_record_fork");
        assert_eq!(pinned_head(&state), before);
    }

    #[tokio::test]
    async fn principal_record_extend_refuses_a_record_that_does_not_verify() {
        let (_guard, state) = fixture(true);
        let (k2, k3) = (key(2), key(3));
        pin(&state, &record(&[(ADD, &key(1), &k2)]));
        let before = pinned_head(&state);
        let mut extended = record(&[(ADD, &key(1), &k2), (ADD, &k2, &k3)]);
        extended.events[1].signature = extended.events[0].signature.clone();
        let error = handle(
            request(&extended),
            context(&k2, Some("guest")),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(refusal_code(error), "principal_record_bad_signature");
        assert_eq!(pinned_head(&state), before);
    }

    #[tokio::test]
    async fn principal_record_extend_over_quota_is_refused() {
        // The fixture class holds three enrolled keys.
        let (_guard, state) = fixture(true);
        let (k2, k3, k4) = (key(2), key(3), key(4));
        pin(&state, &record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3)]));
        let before = pinned_head(&state);
        let extended = record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3), (ADD, &k2, &k4)]);
        let error = handle(
            request(&extended),
            context(&k2, Some("guest")),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(refusal_code(error), "principal_extend_over_quota");
        assert_eq!(pinned_head(&state), before);
    }

    #[tokio::test]
    async fn principal_record_extend_by_the_operator_key_is_not_speaking_for_a_member() {
        let (_guard, state) = fixture(true);
        let (k2, k3) = (key(2), key(3));
        pin(&state, &record(&[(ADD, &key(1), &k2)]));
        let before = pinned_head(&state);
        let operator = ryeos_node_runtime::operator_identity::test_support::load_operator(
            &state.config.app_root,
        )
        .unwrap();
        let extended = record(&[(ADD, &key(1), &k2), (ADD, &k2, &k3)]);
        let context = HandlerContext::new_with_authority(
            operator.principal_id(),
            vec![CAP.to_owned()],
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        )
        .with_signed_request_digest(Some("d".repeat(64)));
        let error = handle(request(&extended), context, state.clone())
            .await
            .unwrap_err();
        assert_eq!(refusal_code(error), "principal_extend_not_speaking");
        assert_eq!(pinned_head(&state), before);
    }

    #[tokio::test]
    async fn principal_record_extend_for_an_unpinned_principal_is_refused() {
        let (_guard, state) = fixture(true);
        let (k2, k3) = (key(2), key(3));
        let extended = record(&[(ADD, &key(1), &k2), (ADD, &k2, &k3)]);
        let error = handle(
            request(&extended),
            context(&k2, Some("guest")),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(refusal_code(error), "principal_extend_not_speaking");
        assert_eq!(pinned_head(&state), None, "nothing was pinned");
    }

    #[tokio::test]
    async fn principal_record_extend_needs_a_member_class() {
        let (_guard, state) = fixture(true);
        let (k2, k3) = (key(2), key(3));
        pin(&state, &record(&[(ADD, &key(1), &k2)]));
        let extended = record(&[(ADD, &key(1), &k2), (ADD, &k2, &k3)]);
        let error = handle(request(&extended), context(&k2, None), state.clone())
            .await
            .unwrap_err();
        assert_eq!(refusal_code(error), "principal_extend_not_member");
    }

    #[tokio::test]
    async fn principal_record_extend_refuses_a_record_of_another_principal_than_named() {
        let (_guard, state) = fixture(true);
        let (k2, k3) = (key(2), key(3));
        pin(&state, &record(&[(ADD, &key(1), &k2)]));
        let extended = record(&[(ADD, &key(1), &k2), (ADD, &k2, &k3)]);
        let named = Request {
            principal: format!("pid:v1:{}", "b".repeat(64)),
            record: extended,
        };
        let error = handle(named, context(&k2, Some("guest")), state.clone())
            .await
            .unwrap_err();
        assert_eq!(refusal_code(error), "principal_extend_principal_mismatch");
    }

    #[tokio::test]
    async fn principal_record_extend_revoke_ends_grants_and_bound_sessions_in_the_same_step() {
        let (_guard, state) = fixture(true);
        let (k2, k3) = (key(2), key(3));
        pin(&state, &record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3)]));
        let k3_fp = issue(&state, &k3);
        let k2_fp = issue(&state, &k2);
        let extended = record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3), (REVOKE, &k2, &k3)]);
        let receipt = handle(
            request(&extended),
            context(&k2, Some("guest")),
            state.clone(),
        )
        .await
        .unwrap();
        // The receipt says the key was revoked, what that does to its grants
        // and sessions, and what it does to past signatures.
        assert_eq!(receipt["stopped_keys"][0]["stop"], "revoked");
        assert_eq!(
            receipt["stopped_keys"][0]["fingerprint"],
            format!("fp:{k3_fp}")
        );
        assert_eq!(
            receipt["stopped_keys"][0]["grants_and_sessions"],
            ENDED_NOTE
        );
        assert_eq!(
            receipt["stopped_keys"][0]["past_signatures"],
            REVOKED_PAST_SIGNATURES
        );
        assert_eq!(receipt["grants_revoked"][0]["fingerprint"], k3_fp.as_str());
        // The stopped key's grant is gone, which is what ends a session bound
        // to it; the submitter's own grant stands.
        assert!(grant_state_is_revoked(&state, &k3_fp));
        assert!(!grant_state_is_revoked(&state, &k2_fp));
        assert_eq!(
            pinned_head(&state).as_deref(),
            Some(extended.verify().unwrap().head_digest())
        );
    }

    #[tokio::test]
    async fn principal_record_extend_retire_ends_the_key_grant_and_says_retired() {
        let (_guard, state) = fixture(true);
        let (k2, k3) = (key(2), key(3));
        pin(&state, &record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3)]));
        let k3_fp = issue(&state, &k3);
        let extended = record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3), (RETIRE, &k2, &k3)]);
        let receipt = handle(
            request(&extended),
            context(&k2, Some("guest")),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(receipt["stopped_keys"][0]["stop"], "retired");
        assert_eq!(
            receipt["stopped_keys"][0]["past_signatures"],
            RETIRED_PAST_SIGNATURES
        );
        assert!(grant_state_is_revoked(&state, &k3_fp));
    }

    #[tokio::test]
    async fn principal_record_extend_refusal_ends_no_grant() {
        // An over-quota extension that also revokes a key ends nothing.
        let (_guard, state) = fixture(true);
        let (k2, k3, k4, k5) = (key(2), key(3), key(4), key(5));
        pin(&state, &record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3)]));
        let k3_fp = issue(&state, &k3);
        let extended = record(&[
            (ADD, &key(1), &k2),
            (ADD, &key(1), &k3),
            (ADD, &k2, &k4),
            (ADD, &k2, &k5),
            (REVOKE, &k2, &k3),
        ]);
        let error = handle(
            request(&extended),
            context(&k2, Some("guest")),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(refusal_code(error), "principal_extend_over_quota");
        assert!(!grant_state_is_revoked(&state, &k3_fp));
    }

    #[tokio::test]
    async fn principal_record_extend_takes_effect_in_the_live_trust_view_without_a_restart() {
        let (_guard, state) = fixture(true);
        let (k2, k3, k4) = (key(2), key(3), key(4));
        let pinned = record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3)]);
        pin(&state, &pinned);
        // What the start-time load of the pin store does.
        let view = state.engine.trust_store.principal_pin_view().unwrap();
        ryeos_engine::trust::attach_principal_pins(
            &state.config.app_root,
            &state.identity.signing_key().verifying_key(),
            &view,
        )
        .unwrap();
        let owner = |key: &SigningKey| {
            state
                .engine
                .trust_store
                .owner_for(&format!("fp:{}", fingerprint(key)))
        };
        assert_eq!(owner(&k3).unwrap().principal.to_string(), pinned.principal);
        assert_eq!(
            owner(&k4).unwrap().via,
            ryeos_engine::trust::OwnerVia::Solo,
            "a key no record names is its own principal"
        );

        // A revoked key stops resolving the moment the extension is pinned.
        let revoked = record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3), (REVOKE, &k2, &k3)]);
        handle(
            request(&revoked),
            context(&k2, Some("guest")),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(owner(&k3).unwrap_err().code(), "owner_key_not_active");

        // An added key starts to speak for the principal at once.
        let added = record(&[
            (ADD, &key(1), &k2),
            (ADD, &key(1), &k3),
            (REVOKE, &k2, &k3),
            (ADD, &k2, &k4),
        ]);
        handle(request(&added), context(&k2, Some("guest")), state.clone())
            .await
            .unwrap();
        let resolved = owner(&k4).unwrap();
        assert_eq!(resolved.principal.to_string(), pinned.principal);
        assert!(matches!(
            resolved.via,
            ryeos_engine::trust::OwnerVia::Record { .. }
        ));
    }
}
