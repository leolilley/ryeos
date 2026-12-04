//! End-to-end key-bound browser sessions over real HTTP.
//!
//! A session minted with `bind_session_to_key` records the minting key and the
//! owner it acts for. Every request the session cookie authenticates must also
//! be signed by exactly that key:
//!
//!   * a signed request through the cookie succeeds;
//!   * the cookie alone is refused `browser_session_signature_required`;
//!   * another admitted key's signature is refused
//!     `browser_session_key_mismatch`;
//!   * a replayed nonce is refused, and a signature made for one route does
//!     not verify on another;
//!   * once the bound key's grant is gone the next request is refused
//!     `browser_session_key_no_longer_owner` and the session has ended.
//!
//! The bound key is the daemon's configured operator key, because only an
//! admitted operator may mint a session on the local lane; a second admitted
//! key stands in for "another key". Revoking the signer record of a running
//! daemon is not possible in this harness, so the owner-changed branches
//! (retired key, re-pin, unlink) are covered by the unit tests of
//! `ryeos-ui::bound_session`; this test removes the grant instead.

use ryeosd::test_support as common;

use common::fast_fixture::{FastFixture, write_authorized_key_with_scopes};
use common::{DaemonHarness, build_signed_headers_for_bytes};
use lillux::crypto::SigningKey;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::Path;

const OTHER_KEY_SCOPES: &[&str] = &["ryeos.execute.service.ui/launch/mint"];

/// A second admitted key, standing in for a key that is not the session's.
fn other_key() -> SigningKey {
    SigningKey::from_bytes(&[77_u8; 32])
}

fn plant_other_key(state_path: &Path, _user: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    write_authorized_key_with_scopes(state_path, &other_key(), &fixture.node, OTHER_KEY_SCOPES)
}

/// Send one request authenticated by the session cookie plus the given
/// signing headers (none when `signed` is empty).
async fn send(
    harness: &DaemonHarness,
    method: reqwest::Method,
    path: &str,
    session_id: &str,
    signed: &[(String, String)],
) -> anyhow::Result<(StatusCode, Value)> {
    let mut request = reqwest::Client::new()
        .request(method, format!("http://{}{path}", harness.bind))
        .header("cookie", format!("ryeos_session={session_id}"));
    for (name, value) in signed {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    let body = response.json().await.unwrap_or(Value::Null);
    Ok((status, body))
}

/// Signing headers for a bodiless GET of `path`, signed by `key`.
fn signed_get(key: &SigningKey, path: &str) -> Vec<(String, String)> {
    build_signed_headers_for_bytes(
        key,
        &common::fast_fixture::node_signing_key(),
        "GET",
        path,
        &[],
    )
}

/// Activate a launch URL the way a browser does and return the session id the
/// `Set-Cookie` header carries.
async fn activate_launch(launch_url: &str) -> anyhow::Result<String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let response = client.get(launch_url).send().await?;
    anyhow::ensure!(
        response.status() == StatusCode::SEE_OTHER,
        "launch activation must redirect, got {}",
        response.status()
    );
    let set_cookie = response
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .ok_or_else(|| anyhow::anyhow!("launch activation set no cookie"))?
        .to_str()?
        .to_owned();
    set_cookie
        .split(';')
        .find_map(|part| part.trim().strip_prefix("ryeos_session="))
        .map(str::to_owned)
        .ok_or_else(|| anyhow::anyhow!("no ryeos_session cookie in `{set_cookie}`"))
}

#[tokio::test]
async fn a_key_bound_session_needs_its_key_on_every_request() -> anyhow::Result<()> {
    let (harness, _fixture) = DaemonHarness::start_fast_with(plant_other_key, |_| {}).await?;
    let operator = common::fast_fixture::user_signing_key();
    let current = "/ui/api/session/current";

    let (status, minted) = harness
        .post_json(
            "/ui/api/launch/mint",
            json!({
                "ui_binding_contract_revision": ryeos_ui::UI_BINDING_CONTRACT_REVISION,
                "root_ref": "config:ryeos/ui/presentation",
                "bind_session_to_key": true,
            }),
        )
        .await?;
    anyhow::ensure!(status == StatusCode::OK, "bound mint: {status} {minted}");
    let session_id = activate_launch(
        minted["launch_url"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("mint returned no launch url"))?,
    )
    .await?;
    anyhow::ensure!(
        minted["session_id"] == json!(session_id),
        "the cookie names the minted session"
    );

    // Signed by the bound key: admitted.
    let (status, answer) = send(
        &harness,
        reqwest::Method::GET,
        current,
        &session_id,
        &signed_get(&operator, current),
    )
    .await?;
    anyhow::ensure!(
        status == StatusCode::OK,
        "signed request: {status} {answer}"
    );

    // The cookie alone is not enough.
    let (status, answer) = send(&harness, reqwest::Method::GET, current, &session_id, &[]).await?;
    anyhow::ensure!(status == StatusCode::UNAUTHORIZED, "cookie alone: {status}");
    anyhow::ensure!(
        answer["error_code"] == "browser_session_signature_required",
        "cookie alone: {answer}"
    );

    // Another admitted key's signature is not the bound key's.
    let (status, answer) = send(
        &harness,
        reqwest::Method::GET,
        current,
        &session_id,
        &signed_get(&other_key(), current),
    )
    .await?;
    anyhow::ensure!(status == StatusCode::UNAUTHORIZED, "other key: {status}");
    anyhow::ensure!(
        answer["error_code"] == "browser_session_key_mismatch",
        "other key: {answer}"
    );

    // A nonce spends once: the same signed request twice.
    let once = signed_get(&operator, current);
    let (status, answer) =
        send(&harness, reqwest::Method::GET, current, &session_id, &once).await?;
    anyhow::ensure!(status == StatusCode::OK, "first use: {status} {answer}");
    let (status, answer) =
        send(&harness, reqwest::Method::GET, current, &session_id, &once).await?;
    anyhow::ensure!(status == StatusCode::UNAUTHORIZED, "replay: {status}");
    anyhow::ensure!(
        answer["error_code"] == "request_replayed",
        "replay: {answer}"
    );

    // A signature binds its route: one made for `current` fails elsewhere.
    let elsewhere = format!("/ui/art/{}", "ab".repeat(32));
    let (status, answer) = send(
        &harness,
        reqwest::Method::GET,
        &elsewhere,
        &session_id,
        &signed_get(&operator, current),
    )
    .await?;
    anyhow::ensure!(status == StatusCode::UNAUTHORIZED, "other route: {status}");
    anyhow::ensure!(
        answer["error_code"] == "request_signature_invalid",
        "other route: {answer}"
    );

    // The bound key's grant is withdrawn: the next request ends the session.
    let fingerprint = lillux::signature::compute_fingerprint(&operator.verifying_key());
    std::fs::remove_file(
        harness
            .state_path
            .join(".ryeos/node/auth/authorized_keys")
            .join(format!("{fingerprint}.toml")),
    )?;
    let (status, answer) = send(
        &harness,
        reqwest::Method::GET,
        current,
        &session_id,
        &signed_get(&operator, current),
    )
    .await?;
    anyhow::ensure!(status == StatusCode::UNAUTHORIZED, "withdrawn: {status}");
    anyhow::ensure!(
        answer["error_code"] == "browser_session_key_no_longer_owner",
        "withdrawn: {answer}"
    );
    let (status, _) = send(&harness, reqwest::Method::GET, current, &session_id, &[]).await?;
    anyhow::ensure!(
        status == StatusCode::UNAUTHORIZED,
        "the ended session answers nothing: {status}"
    );
    Ok(())
}
