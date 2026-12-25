//! A qualification testimony whose signature is not its issuer's is refused on
//! the signature and writes nothing.
//!
//! The gate judges an accept at the identity the testimony names as its
//! issuer; the handler then verifies the signature under that issuer's own
//! key before anything is stored. So a body that names a real attester as its
//! issuer but carries another key's signature, reaches the handler, fails
//! there on the signature, and leaves the content store without it.

use std::sync::Arc;

use base64::Engine as _;
use ryeos_api::handlers::external_content_accept_qualification_testimony::{Request, handle};
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::{AuthorizedKeyPrincipalClass, AuthorizedKeySubject};
use ryeos_state::objects::Attestation;
use serde_json::json;

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use shapes::{Planted, fingerprint, key, planted_node, remote_grant};

const ORIGIN: &str = "site:testimony-origin";

/// Stack for the test's calls: a debug build's handler futures overflow the
/// default two megabytes.
const STACK_BYTES: usize = 64 << 20;

/// The node's own key pinned as the remote at `ORIGIN`, which the accept
/// handler resolves as the authenticated origin.
fn pin_origin(state: &AppState) {
    use ryeos_api::remote::config::{PinSource, Reachability, RemoteConfig, write_remote_pin};
    write_remote_pin(
        &state.config.app_root,
        state.identity.signing_key(),
        &RemoteConfig {
            name: "origin".to_owned(),
            url: None,
            reachability: Reachability::InboundOnly,
            principal_id: state.identity.principal_id(),
            signing_key: format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD
                    .encode(state.identity.verifying_key().raw_bytes())
            ),
            site_id: ORIGIN.to_owned(),
            vault_fingerprint: "sha256:vault".to_owned(),
            ingest_ignore: None,
            project_bindings: Default::default(),
        },
        PinSource::DescriptorWithoutContact,
        None,
    )
    .unwrap();
}

async fn check_the_refusal() {
    let Planted {
        _tmp,
        _owner,
        state,
        ..
    } = planted_node();
    let (issuer, forger) = (key(0xe5), key(0xe6));
    remote_grant(
        &state,
        &issuer,
        &[],
        AuthorizedKeySubject::RemotePrincipal {
            origin_site_id: ORIGIN,
        },
    );
    pin_origin(&state);

    // Names the issuer, signed by another key.
    let statement = Attestation::unsigned(
        "a".repeat(64),
        ryeos_state::external_content::products::qualification_testimony::REMOTE_QUALIFICATION_TESTIMONY_CLAIM
            .to_owned(),
        ryeos_state::external_content::products::qualification_testimony::REMOTE_QUALIFICATION_TESTIMONY_POLICY
            .to_owned(),
        "2026-12-23T00:00:00Z".to_owned(),
        Some("2027-01-01T00:00:00Z".to_owned()),
        json!({}),
    )
    .for_issuer(&fingerprint(&issuer))
    .unwrap();
    let signature = forger.sign(&statement.signing_bytes().unwrap());
    let forged = statement.with_signature(signature.as_bytes()).unwrap();
    let value = forged.to_value();
    let hash = lillux::sha256_hex(lillux::canonical_json(&value).unwrap().as_bytes());

    let caller = HandlerContext::new_with_authority(
        format!("fp:{}", fingerprint(&issuer)),
        Vec::new(),
        true,
        Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
        Some(ORIGIN.to_owned()),
    );
    let state = Arc::new(state);
    let refused = handle(Request { testimony: value }, caller, Arc::clone(&state))
        .await
        .expect_err("a testimony signed by another key is refused");
    let text = format!("{refused:#}");
    println!("{text}");
    // The verification of the issuer's signature is the first thing the
    // handler does with the body, and its refusal is this exact text.
    assert!(
        text.starts_with("signature verification failed"),
        "the refusal is the issuer-signature failure: {text}"
    );

    // Nothing of the testimony reached the content store.
    let authority = state.state_store.pinned_state_authority().unwrap();
    assert!(
        authority
            .cas_store()
            .unwrap()
            .get_object(&hash)
            .unwrap()
            .is_none(),
        "a refused testimony is not stored"
    );
    // Nor did an acceptance of it: the lookup the selection checks use reads
    // the published acceptance heads, and there are none.
    let heads = state
        .state_store
        .with_state_db(|db| {
            db.list_generic_head_refs(
                ryeos_state::external_content::products::qualification_testimony::REMOTE_QUALIFICATION_TESTIMONY_HEAD_NAMESPACE,
            )
        })
        .unwrap();
    assert!(heads.is_empty(), "a refused testimony is not accepted");
}

#[test]
fn a_testimony_signed_by_another_key_is_refused_on_the_signature_and_writes_nothing() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_the_refusal())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}
