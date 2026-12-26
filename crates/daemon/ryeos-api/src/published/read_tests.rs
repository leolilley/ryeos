use std::sync::Arc;

use axum::body::Body;
use axum::extract::Request;

use super::*;

/// What `/published` itself answers for `path`: status, content type and bytes.
async fn served(state: &Arc<AppState>, path: &str) -> (u16, Vec<u8>) {
    let response = serve(
        state.clone(),
        Request::builder().uri(path).body(Body::empty()).unwrap(),
    )
    .await;
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, bytes.to_vec())
}

/// A state with the shipped no-key role live and the node's publication
/// policy, as a running node holds both.
fn live_state() -> (impl Sized, impl Sized, Arc<AppState>) {
    use ryeos_node_runtime::node_policy::sections::{
        caller_roles::{CURRENT_SCHEMA, CallerRolesPolicy, UnknownKeyRoles},
        publication::PublicationPolicy,
    };
    let (tmp, store, mut state) = crate::test_support::build_test_state_with_bundles();
    state.node_policy = Arc::new(
        (*state.node_policy)
            .clone()
            .with_test_record(Arc::new(CallerRolesPolicy {
                schema: CURRENT_SCHEMA,
                no_key: "published-read-live".to_owned(),
                unknown_key: UnknownKeyRoles {
                    token: None,
                    listed: None,
                    open: None,
                },
            }))
            .with_test_record(Arc::new(PublicationPolicy::as_shipped())),
    );
    plant_role(&state, &[]);
    (tmp, store, Arc::new(state))
}

fn plant_role(state: &AppState, without: &[&str]) {
    crate::test_support::plant_node_role(
        state,
        "published-read-live",
        &lillux::signature::sign_content(
            &super::tests::role_without(without),
            state.identity.signing_key(),
            "#",
            None,
        ),
    );
}

fn refusal_body(refusal: &PublishedRefusal) -> Value {
    let mut body = json!({ "code": refusal.code });
    if let (Some(into), Some(from)) = (body.as_object_mut(), refusal.extra.as_object()) {
        into.extend(from.clone());
    }
    json!({ "error": body })
}

#[tokio::test]
async fn a_read_returns_the_bytes_the_published_route_serves() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store, state) = live_state();
    let (status, bytes) = served(&state, "/published").await;
    assert_eq!(status, 200);
    let answer = read(&state, &PublishedRead::List {}).expect("the list reads");
    assert_eq!(answer.bytes, bytes);
}

#[tokio::test]
async fn a_describe_and_a_blob_that_refuse_refuse_as_the_published_route_does() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store, state) = live_state();
    let id = "1".repeat(32);
    let hash = "a".repeat(64);
    for (path, read_it) in [
        (
            format!("/published/{id}"),
            PublishedRead::Describe { id: id.clone() },
        ),
        (
            format!("/published/{id}/blob/{hash}"),
            PublishedRead::Blob {
                id: id.clone(),
                hash: hash.clone(),
            },
        ),
        (
            "/published/not-an-id".to_owned(),
            PublishedRead::Describe {
                id: "not-an-id".to_owned(),
            },
        ),
    ] {
        let (status, bytes) = served(&state, &path).await;
        let refused = read(&state, &read_it).expect_err("nothing is published");
        assert_eq!(refused.status, status, "{path}");
        assert_eq!(
            serde_json::to_vec(&refusal_body(&refused)).unwrap(),
            bytes,
            "{path}"
        );
    }
}

#[test]
fn a_read_the_closed_list_does_not_name_is_not_a_read() {
    for text in [
        json!({ "op": "index" }),
        json!({ "op": "node" }),
        json!({ "op": "list", "id": "x" }),
        json!({ "op": "describe" }),
        json!({ "op": "blob", "id": "x" }),
    ] {
        assert!(
            serde_json::from_value::<PublishedRead>(text.clone()).is_err(),
            "{text}"
        );
    }
    assert_eq!(
        PublishedRead::Blob {
            id: "i".into(),
            hash: "h".into()
        }
        .capability(),
        "ryeos.read.published.blob"
    );
}

#[test]
fn a_read_asks_the_live_no_key_role_each_time() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store, state) = live_state();
    let write = |without: &[&str]| plant_role(&state, without);
    write(&[]);
    assert!(read(&state, &PublishedRead::List {}).is_ok());
    write(&["list"]);
    let refused = read(&state, &PublishedRead::List {}).expect_err("the role no longer holds it");
    assert_eq!(
        (refused.status, refused.code),
        (403, "missing_required_capability")
    );
    write(&[]);
    assert!(read(&state, &PublishedRead::List {}).is_ok());
}
