//! The node's limits on its keyless routes, held outside the route table and
//! keyed by route id.
//!
//! Each keyless route the node's `public_routes` policy names has a
//! concurrency limit and, unless the policy states no byte limit, a rolling
//! 24-hour byte ledger, kept in a file so a restart does not reset the day.
//! The limiter is built once at start from the loaded policy and never rebuilt
//! while the node runs, so neither resets.
//!
//! A keyless request first takes a permit, held until its response body has
//! been sent or dropped; with none free it is answered 503
//! `public_route_concurrency_exceeded`, naming the limit. On a route with a
//! byte limit, before the first byte is sent the whole body length is
//! reserved against the route's day, and never refunded, a client that
//! disconnects included; over the cap it is answered 429
//! `public_route_quota_exhausted` with `Retry-After`. A HEAD or a 304 reserves
//! no bytes but takes a permit. A route with no byte limit charges nothing, so
//! its body may stream. The refusals carry only their code and the limit: no
//! node, operator, version or principal, and no cookie.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::body::Body;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ryeos_node_runtime::node_policy::sections::public_routes::{
    PublicRouteLimits, PublicRoutesPolicy,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::public_address_limits::{AddressLimiter, AddressRefusal};
use crate::published::ByteLedger;

pub const PUBLIC_ROUTE_CONCURRENCY_EXCEEDED: &str = "public_route_concurrency_exceeded";
pub const PUBLIC_ROUTE_QUOTA_EXHAUSTED: &str = "public_route_quota_exhausted";
/// The node's keyless in-flight limit is spent.
pub const PUBLIC_ROUTE_NODE_BUSY: &str = "public_route_node_busy";
/// A source address has spent its allowance, or the limiter has no room to
/// remember another.
pub const PUBLIC_ROUTE_ADDRESS_LIMITED: &str = "public_route_address_limited";
/// A public route the limiter was asked about but the policy does not name.
pub const PUBLIC_ROUTE_UNCONFIGURED: &str = "public_route_unconfigured";
/// A public route's answer whose body length is not exact, so it cannot be
/// charged before it is sent.
pub const PUBLIC_ROUTE_BODY_UNSIZED: &str = "public_route_body_unsized";
/// The served-bytes ledger could not be written.
pub const PUBLIC_ROUTE_LEDGER_UNAVAILABLE: &str = "public_route_ledger_unavailable";
/// Seconds a client is told to wait after the day's cap is spent.
const RETRY_AFTER_SECONDS: &str = "3600";

struct RouteLimit {
    limits: PublicRouteLimits,
    /// The route's day, only when it has a byte limit.
    ledger: Option<Mutex<ByteLedger>>,
    permits: Arc<Semaphore>,
}

/// Per-route limits for every public route the node serves.
pub struct PublicRouteLimiter {
    routes: HashMap<String, RouteLimit>,
    node_permits: Arc<Semaphore>,
    keyless_in_flight_max: u32,
    addresses: AddressLimiter,
    per_address_tracked_max: u32,
}

/// What a keyless request holds until its response body is sent or dropped:
/// a node-wide permit and its route's.
#[derive(Debug)]
pub struct PublicPermit {
    _node: OwnedSemaphorePermit,
    _route: OwnedSemaphorePermit,
}

/// The ledger file for one public route, in the node's state directory.
pub fn ledger_path(state_dir: &Path, route_id: &str) -> PathBuf {
    state_dir.join(format!(
        "public-route-{}.ledger",
        lillux::cas::sha256_hex(route_id.as_bytes())
    ))
}

/// The 500 answer for a route the policy does not name, logged.
fn unconfigured(route_id: &str) -> Response {
    tracing::error!(
        route = route_id,
        "public route limiter asked about a route the policy does not name"
    );
    code_only(StatusCode::INTERNAL_SERVER_ERROR, PUBLIC_ROUTE_UNCONFIGURED)
}

fn code_only(status: StatusCode, code: &'static str) -> Response {
    (status, axum::Json(serde_json::json!({ "code": code }))).into_response()
}

impl PublicRouteLimiter {
    /// A limiter for a node that serves no public route.
    pub fn empty() -> Self {
        Self::build(
            Path::new("/nonexistent"),
            &PublicRoutesPolicy::as_shipped(),
            0,
        )
    }

    /// A limiter naming every keyless route of `table` with no byte limit and
    /// the route's own `concurrent_max`, for a harness that builds an API
    /// state without a node policy.
    #[cfg(any(test, feature = "test-support"))]
    pub fn naming_every_keyless_route(table: &super::RouteTable) -> Self {
        let mut policy = PublicRoutesPolicy::as_shipped();
        policy.keyless_in_flight_max = 1024;
        policy.per_address_capacity = u32::MAX;
        policy.per_address_refill_millis = 1;
        policy.per_address_tracked_max = 1024;
        for route in &table.all {
            if route.raw_response.auth == "none" {
                policy.routes.insert(
                    route.id.clone(),
                    PublicRouteLimits {
                        daily_bytes: None,
                        concurrent_max: route.raw_response.limits.concurrent_max.max(1),
                    },
                );
            }
        }
        Self::build(Path::new("/nonexistent"), &policy, 0)
    }

    /// Build the limiter from the node's policy, loading the ledger of each
    /// named route with a byte limit from `state_dir`.
    pub fn build(state_dir: &Path, policy: &PublicRoutesPolicy, now_ms: i64) -> Self {
        let routes = policy
            .routes
            .iter()
            .map(|(id, limits)| {
                (
                    id.clone(),
                    RouteLimit {
                        limits: *limits,
                        ledger: limits.daily_bytes.map(|_| {
                            Mutex::new(ByteLedger::load(ledger_path(state_dir, id), now_ms))
                        }),
                        permits: Arc::new(Semaphore::new(limits.concurrent_max as usize)),
                    },
                )
            })
            .collect();
        Self {
            routes,
            node_permits: Arc::new(Semaphore::new(policy.keyless_in_flight_max as usize)),
            keyless_in_flight_max: policy.keyless_in_flight_max,
            addresses: AddressLimiter::new(
                policy.per_address_capacity,
                policy.per_address_refill_millis,
                policy.per_address_tracked_max,
            ),
            per_address_tracked_max: policy.per_address_tracked_max,
        }
    }

    /// Admit a request to `route_id` from `address`, or the refusal. The
    /// address's bucket is taken first, then a node-wide permit, then the
    /// route's. A route the policy does not name was never compiled, so it is
    /// never asked for; if it is, that is a fault, logged and answered 500,
    /// never "busy".
    pub fn admit(
        &self,
        route_id: &str,
        address: IpAddr,
        now: Instant,
    ) -> Result<PublicPermit, Response> {
        let Some(route) = self.routes.get(route_id) else {
            return Err(unconfigured(route_id));
        };
        if let Err(refusal) = self.addresses.take(address, now) {
            let mut refused = match refusal {
                AddressRefusal::Drained { .. } => {
                    code_only(StatusCode::TOO_MANY_REQUESTS, PUBLIC_ROUTE_ADDRESS_LIMITED)
                }
                AddressRefusal::TableFull => (
                    StatusCode::TOO_MANY_REQUESTS,
                    axum::Json(serde_json::json!({
                        "code": PUBLIC_ROUTE_ADDRESS_LIMITED,
                        "per_address_tracked_max": self.per_address_tracked_max,
                    })),
                )
                    .into_response(),
            };
            let wait = match refusal {
                AddressRefusal::Drained { retry_after } => retry_after.as_millis().div_ceil(1000),
                AddressRefusal::TableFull => 1,
            }
            .max(1);
            refused.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from_str(&wait.to_string()).expect("a number is a header value"),
            );
            return Err(refused);
        }
        let node = Arc::clone(&self.node_permits)
            .try_acquire_owned()
            .map_err(|_| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    axum::Json(serde_json::json!({
                        "code": PUBLIC_ROUTE_NODE_BUSY,
                        "keyless_in_flight_max": self.keyless_in_flight_max,
                    })),
                )
                    .into_response()
            })?;
        let route_permit = Arc::clone(&route.permits)
            .try_acquire_owned()
            .map_err(|_| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    axum::Json(serde_json::json!({
                        "code": PUBLIC_ROUTE_CONCURRENCY_EXCEEDED,
                        "concurrent_max": route.limits.concurrent_max,
                    })),
                )
                    .into_response()
            })?;
        Ok(PublicPermit {
            _node: node,
            _route: route_permit,
        })
    }

    /// Charge `response` to `route_id`'s day and return it with `permit` held
    /// until its body has been sent or dropped, or the 429 refusal.
    pub fn charge(
        &self,
        route_id: &str,
        method: &Method,
        response: Response,
        permit: PublicPermit,
        now_ms: i64,
    ) -> Response {
        let Some(route) = self.routes.get(route_id) else {
            return unconfigured(route_id);
        };
        let (mut parts, body) = response.into_parts();
        let carries_body = *method != Method::HEAD && parts.status != StatusCode::NOT_MODIFIED;
        let length = axum::body::HttpBody::size_hint(&body).exact();
        if let (true, Some(daily_bytes), Some(ledger)) = (
            carries_body,
            route.limits.daily_bytes,
            route.ledger.as_ref(),
        ) {
            // A route with a byte limit is charged its body's exact length
            // before the first byte is sent. Anything else is not charged
            // blind.
            let Some(length) = length else {
                tracing::error!(
                    route = route_id,
                    "public route answered a body of inexact length; refused, not charged blind"
                );
                return code_only(StatusCode::INTERNAL_SERVER_ERROR, PUBLIC_ROUTE_BODY_UNSIZED);
            };
            let reserved = ledger
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .reserve(now_ms, length, daily_bytes);
            match reserved {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    let mut refused =
                        code_only(StatusCode::TOO_MANY_REQUESTS, PUBLIC_ROUTE_QUOTA_EXHAUSTED);
                    refused.headers_mut().insert(
                        header::RETRY_AFTER,
                        HeaderValue::from_static(RETRY_AFTER_SECONDS),
                    );
                    return refused;
                }
                Err(error) => {
                    tracing::error!(
                        route = route_id,
                        %error,
                        "public route ledger could not be written; request refused"
                    );
                    return code_only(
                        StatusCode::SERVICE_UNAVAILABLE,
                        PUBLIC_ROUTE_LEDGER_UNAVAILABLE,
                    );
                }
            }
        }
        if let Some(length) = length {
            parts.headers.insert(
                header::CONTENT_LENGTH,
                HeaderValue::from_str(&length.to_string()).expect("a length is a header value"),
            );
        }
        let held = tokio_stream::StreamExt::map(body.into_data_stream(), move |chunk| {
            let _held = &permit;
            chunk
        });
        Response::from_parts(parts, Body::from_stream(held))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(daily_bytes: Option<u64>, concurrent_max: u32) -> PublicRoutesPolicy {
        let mut policy = PublicRoutesPolicy::as_shipped();
        policy.keyless_in_flight_max = 8;
        policy.per_address_capacity = 1_000;
        policy.per_address_refill_millis = 1;
        policy.per_address_tracked_max = 100;
        policy.routes.insert(
            "public/front".into(),
            PublicRouteLimits {
                daily_bytes,
                concurrent_max,
            },
        );
        policy
    }

    fn admit(limiter: &PublicRouteLimiter) -> Result<PublicPermit, Response> {
        limiter.admit("public/front", IpAddr::from([192, 0, 2, 1]), Instant::now())
    }

    fn page(bytes: usize) -> Response {
        (StatusCode::OK, vec![b'x'; bytes]).into_response()
    }

    async fn drain(response: Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }

    async fn code_of(response: Response) -> (StatusCode, serde_json::Value, Option<String>) {
        let status = response.status();
        let retry = response
            .headers()
            .get(header::RETRY_AFTER)
            .map(|v| v.to_str().unwrap().to_owned());
        assert!(response.headers().get(header::SET_COOKIE).is_none());
        let body: serde_json::Value = serde_json::from_slice(&drain(response).await).unwrap();
        (status, body, retry)
    }

    #[tokio::test]
    async fn bytes_are_reserved_before_sending_and_the_day_runs_out() {
        let dir = tempfile::tempdir().unwrap();
        let limiter = PublicRouteLimiter::build(dir.path(), &policy(Some(10), 4), 1_000);

        let permit = admit(&limiter).unwrap();
        let sent = limiter.charge("public/front", &Method::GET, page(6), permit, 1_000);
        assert_eq!(sent.status(), StatusCode::OK);
        assert_eq!(sent.headers()[header::CONTENT_LENGTH], "6");
        assert_eq!(drain(sent).await.len(), 6);

        // 6 of 10 spent: another 6 does not fit, and the refusal carries only
        // its code and a Retry-After.
        let permit = admit(&limiter).unwrap();
        let refused = limiter.charge("public/front", &Method::GET, page(6), permit, 1_001);
        let (status, body, retry) = code_of(refused).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            body,
            serde_json::json!({ "code": PUBLIC_ROUTE_QUOTA_EXHAUSTED })
        );
        assert_eq!(retry.as_deref(), Some(RETRY_AFTER_SECONDS));

        // A restart reads the day back from the ledger file.
        let restarted = PublicRouteLimiter::build(dir.path(), &policy(Some(10), 4), 1_002);
        let permit = admit(&restarted).unwrap();
        let refused = restarted.charge("public/front", &Method::GET, page(6), permit, 1_002);
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn a_dropped_body_is_not_refunded() {
        let dir = tempfile::tempdir().unwrap();
        let limiter = PublicRouteLimiter::build(dir.path(), &policy(Some(10), 4), 1_000);
        let permit = admit(&limiter).unwrap();
        let sent = limiter.charge("public/front", &Method::GET, page(8), permit, 1_000);
        drop(sent);
        let permit = admit(&limiter).unwrap();
        let refused = limiter.charge("public/front", &Method::GET, page(3), permit, 1_001);
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn head_and_not_modified_reserve_nothing_but_take_a_permit() {
        let dir = tempfile::tempdir().unwrap();
        let limiter = PublicRouteLimiter::build(dir.path(), &policy(Some(1), 1), 1_000);

        let permit = admit(&limiter).unwrap();
        // The only permit is held while that response is unsent.
        let (status, body, _) = code_of(admit(&limiter).unwrap_err()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            serde_json::json!({ "code": PUBLIC_ROUTE_CONCURRENCY_EXCEEDED, "concurrent_max": 1 })
        );
        let head = limiter.charge("public/front", &Method::HEAD, page(100), permit, 1_000);
        assert_eq!(head.status(), StatusCode::OK);
        drop(head);

        let permit = admit(&limiter).expect("the permit came back");
        let not_modified = limiter.charge(
            "public/front",
            &Method::GET,
            StatusCode::NOT_MODIFIED.into_response(),
            permit,
            1_000,
        );
        assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
        drop(not_modified);

        // Neither spent the one-byte day.
        let permit = admit(&limiter).unwrap();
        let sent = limiter.charge("public/front", &Method::GET, page(1), permit, 1_000);
        assert_eq!(sent.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn the_permit_is_held_until_the_body_is_sent() {
        let dir = tempfile::tempdir().unwrap();
        let limiter = PublicRouteLimiter::build(dir.path(), &policy(Some(1_000), 1), 1_000);
        let permit = admit(&limiter).unwrap();
        let sent = limiter.charge("public/front", &Method::GET, page(4), permit, 1_000);
        // The handler has returned, but the body is unsent: still busy.
        assert!(admit(&limiter).is_err());
        assert_eq!(drain(sent).await.len(), 4);
        assert!(admit(&limiter).is_ok());
    }

    #[tokio::test]
    async fn a_route_the_policy_does_not_name_is_a_logged_fault_not_busy() {
        let limiter = PublicRouteLimiter::empty();
        let refused = admit(&limiter).unwrap_err();
        let (status, body, _) = code_of(refused).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            body,
            serde_json::json!({ "code": PUBLIC_ROUTE_UNCONFIGURED })
        );

        // Charging an unnamed route answers the same.
        let dir = tempfile::tempdir().unwrap();
        let named = PublicRouteLimiter::build(dir.path(), &policy(Some(10), 4), 1_000);
        let permit = admit(&named).unwrap();
        let (status, body, _) =
            code_of(limiter.charge("public/front", &Method::GET, page(1), permit, 1_000)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            body,
            serde_json::json!({ "code": PUBLIC_ROUTE_UNCONFIGURED })
        );
    }

    #[tokio::test]
    async fn a_body_of_inexact_length_is_refused_as_a_fault_not_charged() {
        let dir = tempfile::tempdir().unwrap();
        let limiter = PublicRouteLimiter::build(dir.path(), &policy(Some(1_000), 4), 1_000);
        let permit = admit(&limiter).unwrap();
        let streamed = Response::new(Body::from_stream(tokio_stream::iter(vec![Ok::<
            _,
            std::io::Error,
        >(
            axum::body::Bytes::from_static(b"x"),
        )])));
        let (status, body, _) =
            code_of(limiter.charge("public/front", &Method::GET, streamed, permit, 1_000)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            body,
            serde_json::json!({ "code": PUBLIC_ROUTE_BODY_UNSIZED })
        );
    }

    #[tokio::test]
    async fn a_ledger_that_cannot_be_written_is_its_own_refusal_not_busy() {
        let dir = tempfile::tempdir().unwrap();
        // The ledger's path is a directory, so appending to it fails.
        std::fs::create_dir_all(ledger_path(dir.path(), "public/front")).unwrap();
        let limiter = PublicRouteLimiter::build(dir.path(), &policy(Some(1_000), 4), 1_000);
        let permit = admit(&limiter).unwrap();
        let (status, body, _) =
            code_of(limiter.charge("public/front", &Method::GET, page(1), permit, 1_000)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            serde_json::json!({ "code": PUBLIC_ROUTE_LEDGER_UNAVAILABLE })
        );
    }

    #[tokio::test]
    async fn busy_means_only_that_no_permit_is_free() {
        let dir = tempfile::tempdir().unwrap();
        let limiter = PublicRouteLimiter::build(dir.path(), &policy(Some(1_000), 1), 1_000);
        let _held = admit(&limiter).unwrap();
        let (status, body, _) = code_of(admit(&limiter).unwrap_err()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            serde_json::json!({ "code": PUBLIC_ROUTE_CONCURRENCY_EXCEEDED, "concurrent_max": 1 })
        );
    }

    #[tokio::test]
    async fn a_route_with_no_byte_limit_streams_an_unsized_body_and_charges_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let limiter = PublicRouteLimiter::build(dir.path(), &policy(None, 2), 1_000);
        for _ in 0..3 {
            let permit = admit(&limiter).unwrap();
            let stream = tokio_stream::iter([Ok::<_, std::io::Error>(
                axum::body::Bytes::from_static(b"event"),
            )]);
            let unsized_body = Response::new(Body::from_stream(stream));
            let sent = limiter.charge("public/front", &Method::GET, unsized_body, permit, 1_000);
            assert_eq!(sent.status(), StatusCode::OK);
            assert!(sent.headers().get(header::CONTENT_LENGTH).is_none());
            assert_eq!(drain(sent).await, b"event");
        }
    }

    #[tokio::test]
    async fn past_concurrent_max_a_request_is_refused_naming_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let limiter = PublicRouteLimiter::build(dir.path(), &policy(None, 2), 1_000);
        let first = admit(&limiter).unwrap();
        let second = admit(&limiter).unwrap();
        let (status, body, _) = code_of(admit(&limiter).unwrap_err()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            serde_json::json!({ "code": PUBLIC_ROUTE_CONCURRENCY_EXCEEDED, "concurrent_max": 2 })
        );
        drop((first, second));
        assert!(admit(&limiter).is_ok());
    }

    #[tokio::test]
    async fn an_address_past_its_burst_is_refused_with_a_wait_and_others_are_not() {
        let dir = tempfile::tempdir().unwrap();
        let mut limited = policy(None, 4);
        limited.per_address_capacity = 2;
        limited.per_address_refill_millis = 2_500;
        let limiter = PublicRouteLimiter::build(dir.path(), &limited, 1_000);
        let now = Instant::now();
        let first = IpAddr::from([192, 0, 2, 1]);
        for _ in 0..2 {
            limiter.admit("public/front", first, now).unwrap();
        }
        let (status, body, retry) =
            code_of(limiter.admit("public/front", first, now).unwrap_err()).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            body,
            serde_json::json!({ "code": PUBLIC_ROUTE_ADDRESS_LIMITED })
        );
        assert_eq!(retry.as_deref(), Some("3"));
        limiter
            .admit("public/front", IpAddr::from([192, 0, 2, 2]), now)
            .expect("another address is not limited by the first");
    }

    #[tokio::test]
    async fn a_full_address_table_refuses_a_new_address_naming_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let mut limited = policy(None, 4);
        limited.per_address_capacity = 1;
        limited.per_address_refill_millis = 60_000;
        limited.per_address_tracked_max = 1;
        let limiter = PublicRouteLimiter::build(dir.path(), &limited, 1_000);
        let now = Instant::now();
        limiter
            .admit("public/front", IpAddr::from([192, 0, 2, 1]), now)
            .unwrap();
        let refused = limiter
            .admit("public/front", IpAddr::from([192, 0, 2, 2]), now)
            .unwrap_err();
        let (status, body, retry) = code_of(refused).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            body,
            serde_json::json!({
                "code": PUBLIC_ROUTE_ADDRESS_LIMITED,
                "per_address_tracked_max": 1
            })
        );
        assert!(retry.is_some());
    }

    #[tokio::test]
    async fn the_node_wide_limit_refuses_across_routes_naming_itself() {
        let dir = tempfile::tempdir().unwrap();
        let mut two = policy(None, 4);
        two.keyless_in_flight_max = 2;
        two.routes.insert(
            "public/media".into(),
            PublicRouteLimits {
                daily_bytes: None,
                concurrent_max: 4,
            },
        );
        let limiter = PublicRouteLimiter::build(dir.path(), &two, 1_000);
        let address = IpAddr::from([192, 0, 2, 1]);
        let now = Instant::now();
        let _a = limiter.admit("public/front", address, now).unwrap();
        let _b = limiter.admit("public/media", address, now).unwrap();
        let (status, body, _) =
            code_of(limiter.admit("public/front", address, now).unwrap_err()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            serde_json::json!({ "code": PUBLIC_ROUTE_NODE_BUSY, "keyless_in_flight_max": 2 })
        );
    }
}
