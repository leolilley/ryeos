//! The context a run's callbacks retain from the request that started it does
//! not keep that request's signature digest when it is handed to nested work.

use std::time::Duration;

use ryeos_app::callback_token::ThreadAuthStore;
use ryeos_app::handler_context::HandlerContext;

const PRINCIPAL: &str = "fp:run-owner";
const SITE: &str = "site:run-context";

fn retained_from_a_signed_request() -> HandlerContext {
    let mut context = HandlerContext::new(
        PRINCIPAL.to_owned(),
        vec!["ryeos.execute.service.identity/renew-key".to_owned()],
        true,
    )
    .with_signed_request_digest(Some("a".repeat(64)))
    .with_fresh_act(true);
    context.authenticated_origin_site_id = Some(SITE.to_owned());
    context
}

#[test]
fn nested_work_does_not_hold_the_launching_requests_signature_digest() {
    let store = ThreadAuthStore::new();
    let retained = retained_from_a_signed_request();
    let state = store
        .mint(
            "T-run",
            PRINCIPAL.to_owned(),
            retained.scopes.clone(),
            Some(retained),
            SITE,
            SITE,
            Duration::from_secs(300),
        )
        .expect("mint the run's thread authority");
    assert!(
        state
            .handler_context()
            .is_some_and(HandlerContext::is_fresh_act),
        "the run itself retains the fact from the request that launched it"
    );
    assert_eq!(
        state
            .handler_context()
            .and_then(|context| context.signed_request_digest.as_deref()),
        Some("a".repeat(64).as_str()),
        "the run itself retains the digest of the request that launched it"
    );
    let nested = state
        .narrowed_handler_context(state.caller_scopes.clone(), SITE, SITE)
        .expect("narrow for nested work")
        .expect("a retained context to narrow");
    assert!(
        !nested.is_fresh_act(),
        "nested work never holds the fresh-act fact"
    );
    assert_eq!(
        nested.signed_request_digest, None,
        "a run's service callback, detached child or followed child holds no digest of the \
         request that launched the run"
    );
}

/// The context a browser seat's request holds: the browser-session invoker
/// authenticated it (a minted session grant, no signed-request digest), so it
/// is the person's own act.
fn retained_from_a_seat() -> HandlerContext {
    HandlerContext::new(
        PRINCIPAL.to_owned(),
        vec!["ryeos.execute.service.ui/invocations/dispatch".to_owned()],
        false,
    )
    .with_minted_session_grant(Some(ryeos_app::handler_context::MintedSessionGrant {
        session_id: "session-1".to_owned(),
        granted_caps: vec!["ryeos.execute.service.ui/invocations/dispatch".to_owned()],
    }))
    .with_fresh_act(true)
}

#[test]
fn a_run_launched_from_a_seat_keeps_its_session_and_holds_no_fresh_act_nested() {
    let store = ThreadAuthStore::new();
    let retained = retained_from_a_seat();
    assert!(retained.is_fresh_act(), "the seat's own request is the act");
    let state = store
        .mint(
            "T-seat-run",
            PRINCIPAL.to_owned(),
            retained.scopes.clone(),
            Some(retained),
            SITE,
            SITE,
            Duration::from_secs(300),
        )
        .expect("mint the run's thread authority");
    let nested = state
        .narrowed_handler_context(state.caller_scopes.clone(), SITE, SITE)
        .expect("narrow for nested work")
        .expect("a retained context to narrow");
    assert!(
        !nested.is_fresh_act(),
        "a run launched from a seat holds no fresh act in nested work"
    );
    assert_eq!(
        nested.browser_session_id(),
        Some("session-1"),
        "the session grant is kept; the fresh-act fact is what the gate reads"
    );
}

#[test]
fn the_requests_act_survives_narrowing_only_as_the_held_act_for_its_root_service() {
    let request = retained_from_a_signed_request();
    let act = request.request_fresh_act().expect("a signed request's act");
    let narrowed = request
        .narrowed_for_execution(request.scopes.clone(), SITE, SITE)
        .expect("narrow")
        .holding_root_fresh_act(Some(act));
    // Held, not carried: nothing reads it as the call's own act.
    assert!(!narrowed.is_fresh_act());
    assert_eq!(narrowed.signed_request_digest, None);
    // Nested work narrows again and holds none of it.
    let nested = narrowed
        .narrowed_for_execution(narrowed.scopes.clone(), SITE, SITE)
        .expect("narrow");
    let mut nested = nested;
    assert!(nested.take_request_act().is_none());
    // The root service step takes it back, with the digest the request carried.
    let mut held = narrowed;
    let act = held.take_request_act().expect("held act");
    assert!(held.take_request_act().is_none());
    let root = held.with_root_service_act(act);
    assert!(root.is_fresh_act());
    assert_eq!(root.signed_request_digest, Some("a".repeat(64)));
}

#[test]
fn a_request_nothing_authenticated_holds_no_act() {
    let context = HandlerContext::new(PRINCIPAL.to_owned(), Vec::new(), true);
    assert!(context.request_fresh_act().is_none());
}

#[test]
fn an_ingress_that_does_not_narrow_gives_its_act_to_the_root_step_alone() {
    // The context as a signed invoker built it, never narrowed.
    let mut context = retained_from_a_signed_request();
    let act = context.take_request_act().expect("the set act");
    assert!(!context.is_fresh_act());
    assert_eq!(context.signed_request_digest, None);
    assert!(context.take_request_act().is_none());
    let root = context.with_root_service_act(act);
    assert!(root.is_fresh_act());
    assert_eq!(root.signed_request_digest, Some("a".repeat(64)));
}
