use super::EngineError;
use crate::trust::TrustError;
use std::sync::Arc;

fn refusal() -> TrustError {
    TrustError::PrincipalKeyRevoked {
        fingerprint: "12".repeat(32),
        principal: format!("pid:v1:{}", "34".repeat(32)),
    }
}

#[test]
fn a_trust_refusal_is_reached_through_zero_one_and_two_shared_layers() {
    let bare = EngineError::Trust(refusal());
    let once = EngineError::Shared(Arc::new(EngineError::Trust(refusal())));
    let twice = EngineError::Shared(Arc::new(EngineError::Shared(Arc::new(EngineError::Trust(
        refusal(),
    )))));
    for error in [&bare, &once, &twice] {
        let found = error.trust_refusal().expect("the refusal is reached");
        assert_eq!(found.code(), refusal().code());
        assert_eq!(found.to_string(), refusal().to_string());
    }
}

#[test]
fn an_error_that_carries_no_trust_refusal_reaches_none_however_it_is_wrapped() {
    let other = EngineError::EffectiveItemUntrusted {
        canonical_ref: "tool:x".into(),
        fingerprint: "f".into(),
    };
    assert!(other.trust_refusal().is_none());
    let wrapped = EngineError::Shared(Arc::new(EngineError::Shared(Arc::new(other))));
    assert!(wrapped.trust_refusal().is_none());
}
