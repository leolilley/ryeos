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
