use serde_json::{Value, json};

use super::*;
use crate::node_policy::sections::ui_browser_sessions::UiBrowserSessionPolicy;

fn body() -> Value {
    json!({
        "schema": 8,
        "session_ttl_secs": 28800,
        "session_idle_secs": 3600,
        "launch_token_ttl_secs": 60,
        "session_scopes": ["ryeos.execute.service.ui/*"],
        "max_session_bootstrap_bytes": 4194304,
        "max_live_binding_attachments_per_session": 16,
        "max_presentations_per_session": 16,
        "max_surface_instances_per_presentation": 16,
        "max_art_grants": 256,
        "shared_presentation": {
            "max_declaration_bytes": 65536, "max_dialogs": 16,
            "max_initial_surfaces": 16, "max_label_bytes": 128, "max_mount_id_bytes": 64
        },
        "seat": {
            "kind": "seat_session", "max_replay_frame_events": 64,
            "max_replay_frame_bytes": 4194304
        },
        "frame_ancestors": [],
        "page_origins": [],
        "preflight_max_age_secs": 600
    })
}

fn policy(public_origin: Option<&str>, pages: &[&str]) -> anyhow::Result<UiBrowserSessionPolicy> {
    let mut body = body();
    body["page_origins"] = json!(pages);
    if let Some(origin) = public_origin {
        body["public_origin"] = json!(origin);
    }
    let policy: UiBrowserSessionPolicy = serde_json::from_value(body)?;
    policy.validate()?;
    Ok(policy)
}

#[test]
fn a_page_origin_that_is_not_a_bare_canonical_origin_is_refused() {
    for bad in [
        "https://a.example/path",
        "https://a.example/",
        "https://*.example",
        "*",
        "null",
        "https://a.example?x=1",
        "https://user@a.example",
        "ftp://a.example",
        "https://A.example",
        "HTTPS://a.example",
        "https://a.example:443",
        "http://a.example:80",
        "https://a.example:0",
        "https://a.example:99999",
        "https://",
        "",
    ] {
        assert!(policy(None, &[bad]).is_err(), "{bad:?} was accepted");
    }
    assert!(policy(None, &["https://a.example", "https://a.example"]).is_err());
    assert!(
        policy(
            None,
            &[
                "https://a.example",
                "http://b.example:8080",
                "https://[::1]:9"
            ]
        )
        .is_ok()
    );
}

#[test]
fn the_preflight_age_is_bounded_and_required() {
    let mut body = body();
    body["preflight_max_age_secs"] = json!(7201);
    let policy: UiBrowserSessionPolicy = serde_json::from_value(body.clone()).unwrap();
    assert!(policy.validate().is_err());
    body.as_object_mut()
        .unwrap()
        .remove("preflight_max_age_secs");
    assert!(serde_json::from_value::<UiBrowserSessionPolicy>(body).is_err());
}

#[test]
fn the_launch_url_origin_classifies_own() {
    for public in [
        None,
        Some("https://node.example"),
        Some("http://node.example:8443"),
    ] {
        let policy = policy(public, &["https://page.example"]).unwrap();
        let launch = policy.launch_url("127.0.0.1:7400", "/ui/launch/x");
        let origin = launch.split("/ui/").next().unwrap();
        assert_eq!(
            policy.classify_origin("127.0.0.1:7400", Some(origin)),
            OriginClass::Own,
            "{launch}"
        );
    }
}

#[test]
fn localhost_and_the_loopback_address_are_not_one_origin() {
    let policy = policy(None, &[]).unwrap();
    assert_eq!(
        policy.classify_origin("127.0.0.1:7400", Some("http://localhost:7400")),
        OriginClass::Foreign
    );
}

#[test]
fn classification_is_exact_and_null_is_another_site() {
    let policy = policy(Some("https://node.example"), &["https://page.example"]).unwrap();
    let class = |header| policy.classify_origin("127.0.0.1:7400", header);
    assert_eq!(class(None), OriginClass::Absent);
    assert_eq!(class(Some("https://node.example")), OriginClass::Own);
    assert_eq!(class(Some("HTTPS://Node.Example:443")), OriginClass::Own);
    assert_eq!(class(Some("https://page.example")), OriginClass::Listed);
    assert_eq!(class(Some("null")), OriginClass::Foreign);
    assert_eq!(class(Some("")), OriginClass::Foreign);
    assert_eq!(
        class(Some("https://node.example.evil.example")),
        OriginClass::Foreign
    );
    assert_eq!(class(Some("https://page.example/x")), OriginClass::Foreign);
    assert_eq!(
        class(Some("https://page.example@evil.example")),
        OriginClass::Foreign
    );
    assert_eq!(class(Some("https://other.example")), OriginClass::Foreign);
    assert!(OriginClass::Absent.admits_session_cookie());
    assert!(OriginClass::Own.admits_session_cookie());
    assert!(!OriginClass::Listed.admits_session_cookie());
    assert!(!OriginClass::Foreign.admits_session_cookie());
}

#[test]
fn a_listed_origin_answers_with_its_listed_spelling() {
    let policy = policy(None, &["https://page.example"]).unwrap();
    assert_eq!(
        policy.listed_page_origin("HTTPS://PAGE.example:443"),
        Some("https://page.example")
    );
    assert_eq!(policy.listed_page_origin("https://other.example"), None);
    assert_eq!(policy.listed_page_origin("null"), None);
}
