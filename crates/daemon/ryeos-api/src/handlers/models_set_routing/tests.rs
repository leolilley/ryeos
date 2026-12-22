use super::keeps_default_tier;
use serde_json::json;

fn tier() -> serde_json::Value {
    json!({"provider": "p", "model": "m", "context_window": 1000})
}

#[test]
fn a_default_tier_only_the_old_node_copy_held_is_not_kept_by_a_body_that_omits_it() {
    // The bundle declares no default; the body names another tier only.
    let bundle = json!({"other": tier()});
    assert!(!keeps_default_tier(bundle, json!({"extra": tier()})));
}

#[test]
fn the_default_tier_the_bundle_declares_stays_when_the_body_omits_it() {
    let bundle = json!({"general": tier()});
    assert!(keeps_default_tier(bundle, json!({"extra": tier()})));
}

#[test]
fn a_body_that_names_the_default_tier_keeps_it() {
    assert!(keeps_default_tier(json!({}), json!({"general": tier()})));
}
