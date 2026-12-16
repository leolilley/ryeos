use anyhow::Context;
use reqwest::StatusCode;

use super::RemoteHttpError;
use crate::handler_error::{HandlerError, extract_handler_error};

fn refusal(status: StatusCode, body: &str) -> anyhow::Error {
    anyhow::Error::new(RemoteHttpError {
        method: "POST",
        url: "https://peer.example/bundle/export".to_owned(),
        status,
        body: body.to_owned(),
    })
}

fn structured(error: &anyhow::Error) -> (u16, serde_json::Value) {
    match extract_handler_error(error) {
        Some(HandlerError::Structured { code, status, body }) => {
            assert_eq!(code, "remote_http_error");
            (status, body)
        }
        other => panic!("expected the typed remote refusal, got {other:?}"),
    }
}

#[test]
fn a_peer_refusal_keeps_its_status_and_its_own_typed_code() {
    for (status, code) in [
        (StatusCode::UNAUTHORIZED, "unauthorized"),
        (StatusCode::FORBIDDEN, "service_cap_denied"),
    ] {
        let body = serde_json::json!({"code": code, "error": "no"}).to_string();
        let error = refusal(status, &body).context("fetching the bundle");
        let (http_status, body) = structured(&error);
        assert_eq!(http_status, status.as_u16());
        assert_eq!(body["remote"]["status"], status.as_u16());
        assert_eq!(body["remote"]["code"], code);
        assert_eq!(body["remote"]["body"]["error"], "no");
        assert_eq!(body["retryable"], false, "a refusal is not retryable");
    }
}

#[test]
fn a_peer_server_error_is_retryable_and_distinct_from_a_refusal() {
    let (status, body) = structured(&refusal(StatusCode::BAD_GATEWAY, "upstream gone"));
    assert_eq!(status, 502);
    assert_eq!(body["retryable"], true);
    assert!(
        body["remote"].get("code").is_none(),
        "a non-JSON body names no code"
    );
    let (_, refused) = structured(&refusal(StatusCode::FORBIDDEN, r#"{"code":"x"}"#));
    assert_ne!(body["retryable"], refused["retryable"]);
}

#[test]
fn the_peers_own_retryable_word_wins_over_the_status_class() {
    let body = serde_json::json!({"code": "busy", "retryable": true}).to_string();
    let (_, mapped) = structured(&refusal(StatusCode::FORBIDDEN, &body));
    assert_eq!(mapped["retryable"], true);
}

#[test]
fn a_code_is_read_from_a_json_field_never_from_text() {
    let (_, mapped) = structured(&refusal(
        StatusCode::FORBIDDEN,
        "denied, code=service_cap_denied",
    ));
    assert!(mapped["remote"].get("code").is_none());
    let (_, mapped) = structured(&refusal(StatusCode::FORBIDDEN, r#"{"error":"code: x"}"#));
    assert!(mapped["remote"].get("code").is_none());
}

#[test]
fn a_chain_with_no_remote_refusal_stays_unmapped() {
    let error = anyhow::anyhow!("connection reset").context("fetching the bundle");
    assert!(extract_handler_error(&error).is_none());
}
