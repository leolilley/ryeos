//! `GET /published/node`: a stranger fetches the descriptor the operator
//! issued, and only that. The route reads a stored document and never signs.

use ryeos_api::remote::descriptor::{RemoteDescriptor, descriptor_id};
use ryeosd::test_support::DaemonHarness;
use serde_json::{Value, json};

async fn get(h: &DaemonHarness, path: &str) -> (u16, Vec<u8>) {
    let (status, _, body) = h
        .raw_request(reqwest::Method::GET, path)
        .await
        .expect("GET");
    (status.as_u16(), body)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_fetches_the_issued_descriptor_and_nothing_before_it_is_issued() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");

    // Nothing is issued: the route answers one typed refusal and signs nothing.
    let (status, body) = get(&h, "/published/node").await;
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (status, &value["error"]["code"]),
        (404, &json!("node_descriptor_not_issued"))
    );

    // Building a descriptor without `issue` keeps nothing.
    let (status, built) = h
        .post_execute(
            "service:remote/descriptor",
            ".",
            json!({ "name": "home", "serves": ["publication"] }),
        )
        .await
        .expect("post /execute");
    assert_eq!(status.as_u16(), 200, "{built:#}");
    assert_eq!(built["result"]["issued"], json!(false));
    let (status, _) = get(&h, "/published/node").await;
    assert_eq!(status, 404);

    // An unknown lane is refused and nothing is kept.
    let (status, refused) = h
        .post_execute(
            "service:remote/descriptor",
            ".",
            json!({ "name": "home", "serves": ["telemetry"], "issue": true }),
        )
        .await
        .expect("post /execute");
    assert_ne!(status.as_u16(), 200, "{refused:#}");
    let (status, _) = get(&h, "/published/node").await;
    assert_eq!(status, 404);

    // Issuing keeps it, and the stranger reads exactly the signed text.
    let (status, issued) = h
        .post_execute(
            "service:remote/descriptor",
            ".",
            json!({ "name": "home", "serves": ["publication"], "issue": true }),
        )
        .await
        .expect("post /execute");
    assert_eq!(status.as_u16(), 200, "{issued:#}");
    let yaml = issued["result"]["yaml"].as_str().unwrap().to_owned();
    assert_eq!(issued["result"]["issued"], json!(true));
    assert_eq!(
        issued["result"]["descriptor_id"],
        json!(descriptor_id(&yaml))
    );

    let (status, served) = get(&h, "/published/node").await;
    assert_eq!(status, 200);
    let served = String::from_utf8(served).unwrap();
    assert_eq!(served, yaml);
    assert_eq!(descriptor_id(&served), descriptor_id(&yaml));
    let descriptor = RemoteDescriptor::parse_signed(&served).expect("verifies under its own key");
    assert_eq!(descriptor.serves, ["publication"]);
    assert_eq!(descriptor.version, 3);
}
