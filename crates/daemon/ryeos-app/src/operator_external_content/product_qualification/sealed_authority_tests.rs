use ryeos_engine::contracts::Principal;

use super::sealed_authority::narrowed_to_sealed_authority;
use crate::handler_context::HandlerContext;

fn sealed() -> Principal {
    Principal {
        fingerprint: "fp:caller".into(),
        scopes: vec!["a".into(), "b".into()],
    }
}

fn context(fingerprint: &str, scopes: &[&str]) -> HandlerContext {
    HandlerContext::new(
        fingerprint.into(),
        scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        true,
    )
}

#[test]
fn a_caller_with_wider_grants_reaches_the_run_holding_exactly_the_sealed_scopes() {
    let wider = context("fp:caller", &["a", "b", "c", "d"]);
    let narrowed =
        narrowed_to_sealed_authority(&wider, &sealed(), "site:a", "site:a").expect("narrowed");
    let mut scopes = narrowed.scopes.clone();
    scopes.sort();
    assert_eq!(scopes, vec!["a".to_owned(), "b".to_owned()]);
    narrowed
        .validate_execution_authority("fp:caller", &sealed().scopes, "site:a", "site:a")
        .expect("the equality check still holds");
}

#[test]
fn a_caller_lacking_a_sealed_scope_is_refused() {
    let narrower = context("fp:caller", &["a"]);
    let refusal = narrowed_to_sealed_authority(&narrower, &sealed(), "site:a", "site:a")
        .unwrap_err()
        .to_string();
    assert!(
        refusal.contains("does not hold sealed execution scope `b`"),
        "{refusal}"
    );
}

#[test]
fn another_principal_is_refused_even_holding_every_sealed_scope() {
    let other = context("fp:other", &["a", "b", "c"]);
    let refusal = narrowed_to_sealed_authority(&other, &sealed(), "site:a", "site:a")
        .unwrap_err()
        .to_string();
    assert!(refusal.contains("handler fingerprint differs"), "{refusal}");
}
