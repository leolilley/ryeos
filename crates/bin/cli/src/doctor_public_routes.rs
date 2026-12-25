//! Doctor row `public_routes`: the keyless routes the running node left out
//! at its start.
//!
//! A keyless route (`auth: none`) is served only when the node's
//! `public_routes` policy names its id with its limits. One it does not name is left out of
//! the route table at start, its path answered as any unknown path is, and the
//! rest of the node starts. The daemon decides this when it builds the table
//! and reports it through `service:system/routes`; this row asks it, with a
//! short deadline. A stopped node, or one that does not answer, reports the
//! row `not_checked`. The row WARNs while any public route is left out.

use std::path::Path;
use std::time::Duration;

use ryeos_core_tools::actions::doctor::{CheckResult, NA, OK, WARN};
use serde_json::{Value, json};

pub(crate) const ROW: &str = "public_routes";
const ROUTES_REF: &str = "service:system/routes";
const DEADLINE: Duration = Duration::from_secs(10);

fn row(status: &str, detail: Value) -> CheckResult {
    CheckResult {
        name: ROW.to_owned(),
        status: status.to_owned(),
        detail,
    }
}

/// The row for a node whose daemon was not asked.
pub(crate) fn not_checked(note: &str, fix: Option<&str>) -> CheckResult {
    let mut detail = json!({ "state": "not_checked", "note": note });
    if let Some(fix) = fix {
        detail["fix"] = json!(fix);
    }
    row(NA, detail)
}

/// The row for a running node, asked live.
pub(crate) async fn check(app_root: &Path) -> CheckResult {
    match tokio::time::timeout(
        DEADLINE,
        crate::dispatcher::execute_service(app_root, ROUTES_REF, json!({})),
    )
    .await
    {
        Ok(Ok(answer)) => from_answer(&answer),
        Ok(Err(error)) => unanswered(&format!("{error:#}")),
        Err(_) => unanswered(&format!(
            "the daemon did not answer within {} s",
            DEADLINE.as_secs()
        )),
    }
}

fn unanswered(error: &str) -> CheckResult {
    row(
        WARN,
        json!({
            "state": "not_checked",
            "error": error,
            "note": "the running daemon did not answer the routes call",
        }),
    )
}

fn from_answer(answer: &Value) -> CheckResult {
    let skipped: Vec<Value> = answer["skipped_public_routes"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    // Both the route file's own concurrency limit and the policy's are
    // enforced, so the lower applies; each route where they differ is shown
    // with the one that applies.
    let concurrency: Vec<Value> = answer["public_route_concurrency"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let with_concurrency = |mut detail: Value| {
        if !concurrency.is_empty() {
            detail["concurrency"] = json!(concurrency);
            detail["concurrency_note"] = json!(
                "a keyless route is held to both its route file's limits.concurrent_max and the public_routes policy's concurrent_max; the lower applies (effective_concurrent_max)"
            );
        }
        detail
    };
    if skipped.is_empty() {
        return row(OK, with_concurrency(json!({ "skipped": [] })));
    }
    let any = |code: &str| skipped.iter().any(|route| route["code"] == code);
    if any("route_lends_beyond_no_key_role") {
        return row(
            WARN,
            with_concurrency(json!({
                "code": "route_lends_beyond_no_key_role",
                "skipped": skipped,
                "note": "a keyless route lends a capability the node's no-key role does not hold, so the node does not serve it (each skipped route carries its own code)",
                "fix": "add the capability to the role the caller_roles policy names for no_key, or remove the bundle that carries the route, then restart",
            })),
        );
    }
    if any("public_route_byte_limit_on_stream") {
        return row(
            WARN,
            with_concurrency(json!({
                "code": "public_route_byte_limit_on_stream",
                "skipped": skipped,
                "note": "a keyless route whose answer streams has a daily_bytes limit in the public_routes policy; a streamed body cannot be charged before it is sent, so the node does not serve it (each skipped route carries its own code)",
                "fix": "set daily_bytes to null for that route in the public_routes policy section, then restart",
            })),
        );
    }
    row(
        WARN,
        with_concurrency(json!({
            "code": "public_route_limits_missing",
            "skipped": skipped,
            "note": "these routes are keyless, but the node's public_routes policy does not name them with their limits, so the node does not serve them",
            "fix": "name each route id in the public_routes policy section with its limits, then restart; or remove the bundle that carries them",
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_skipped_public_route_is_ok() {
        let answer = json!({ "routes": [], "skipped_public_routes": [] });
        assert_eq!(from_answer(&answer).status, OK);
    }

    #[test]
    fn a_skipped_public_route_warns_and_names_it() {
        let answer = json!({
            "skipped_public_routes": [
                { "id": "public/front", "path": "/", "code": "public_route_limits_missing" }
            ]
        });
        let check = from_answer(&answer);
        assert_eq!(check.status, WARN);
        assert_eq!(check.detail["code"], "public_route_limits_missing");
        assert_eq!(check.detail["skipped"][0]["id"], "public/front");
    }

    #[test]
    fn a_route_set_aside_for_lending_beyond_the_no_key_role_is_named_by_its_code() {
        let check = from_answer(&json!({
            "skipped_public_routes": [
                { "id": "hooks/lend", "path": "/hooks/lend", "code": "route_lends_beyond_no_key_role" }
            ]
        }));
        assert_eq!(check.detail["code"], "route_lends_beyond_no_key_role");
    }

    #[test]
    fn a_byte_limit_on_a_streaming_route_is_named_by_its_code_and_fix() {
        let check = from_answer(&json!({
            "skipped_public_routes": [
                {
                    "id": "external-execution/channel-stream",
                    "path": "/external-execution/channel/{a}/{b}/stream",
                    "code": "public_route_byte_limit_on_stream"
                }
            ]
        }));
        assert_eq!(check.status, WARN);
        assert_eq!(check.detail["code"], "public_route_byte_limit_on_stream");
        assert!(
            check.detail["fix"]
                .as_str()
                .unwrap()
                .contains("daily_bytes")
        );
    }

    #[test]
    fn the_effective_concurrency_is_shown_where_route_and_policy_differ() {
        let differing = json!([{
            "id": "public/front",
            "route_concurrent_max": 64,
            "policy_concurrent_max": 200,
            "effective_concurrent_max": 64
        }]);
        let check = from_answer(&json!({
            "skipped_public_routes": [],
            "public_route_concurrency": differing
        }));
        assert_eq!(check.status, OK);
        assert_eq!(check.detail["concurrency"], differing);
        assert!(
            check.detail["concurrency_note"]
                .as_str()
                .unwrap()
                .contains("the lower applies")
        );
        // Where they agree there is nothing to show.
        let same = from_answer(&json!({ "skipped_public_routes": [] }));
        assert!(same.detail.get("concurrency").is_none());
    }
}
