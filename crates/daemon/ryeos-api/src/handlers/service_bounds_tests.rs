use super::item_max_items;
use crate::test_support::build_test_state;

/// A refusal raised while resolving the service item reaches the caller with
/// its typed error still in the chain, so a trust or declared refusal inside
/// the resolve is not flattened to its message.
#[test]
fn a_resolve_refusal_keeps_its_typed_error_in_the_chain() {
    let (_tmp, _store, state) = build_test_state();
    let error = item_max_items(&state, "service:system/not-installed").unwrap_err();
    assert!(
        error
            .chain()
            .any(|cause| cause.is::<ryeos_engine::error::EngineError>()),
        "the typed engine error is dropped from the chain: {error:#}"
    );
}
