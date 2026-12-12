//! A signed service request that arrived on the node's operator socket.
//!
//! The operator socket carries the same signed request the HTTP listener
//! does, as data, to the same router and the same request check. The only
//! difference is the arrival this module records on the request: it is the
//! one place [`Arrival::LocalSocket`](crate::auth::Arrival) is set, and only
//! the operator socket's transport calls it. A request with no recorded
//! arrival (the HTTP listener, loopback included, and every in-process call
//! into the router) arrived from the network.

use axum::http::HeaderName;

/// The socket method that carries a signed service request.
pub const SERVICE_REQUEST_METHOD: &str = "service.request";

/// Whether a request header may travel on the socket: the signed-request
/// headers and the body's content type, nothing else.
pub fn header_allowed(name: &HeaderName) -> bool {
    name.as_str().starts_with("x-ryeos-") || name == axum::http::header::CONTENT_TYPE
}

/// Record that `request` arrived on the operator socket.
pub fn mark_arrival(request: &mut axum::extract::Request) {
    request
        .extensions_mut()
        .insert(crate::auth::Arrival::LocalSocket);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{Arrival, RequestArrival};

    #[test]
    fn only_the_mark_records_the_local_socket_and_no_header_does() {
        let mut request = axum::http::Request::builder()
            .uri("/execute")
            .header("x-ryeos-arrival", "local_socket")
            .header("x-forwarded-for", "127.0.0.1")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(
            RequestArrival::of(request.extensions()).get(),
            Arrival::Network
        );
        mark_arrival(&mut request);
        assert_eq!(
            RequestArrival::of(request.extensions()).get(),
            Arrival::LocalSocket
        );
    }

    #[test]
    fn only_signed_request_headers_and_content_type_may_travel() {
        for allowed in ["x-ryeos-key-id", "x-ryeos-signature", "content-type"] {
            assert!(
                header_allowed(&HeaderName::from_static(allowed)),
                "{allowed}"
            );
        }
        for refused in ["host", "cookie", "x-forwarded-for", "authorization"] {
            assert!(
                !header_allowed(&HeaderName::from_static(refused)),
                "{refused}"
            );
        }
    }
}
