//! The fields a forwarded request body carries beside its own parameters.

use serde_json::Value;

/// Add the owner a bound project recorded (`expected_owner`) to a request
/// body. The remote compares it with its own resolver and refuses
/// `remote_owner_changed`; it is never used as the owner.
pub(super) fn with_expected_owner(
    mut body: Value,
    expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
) -> Value {
    if let Some(owner) = expected_owner {
        body["expected_owner"] = Value::String(owner.to_string());
    }
    body
}

/// A body for a forwarded `/execute` or `/push-head`: the bound owner, and the
/// origin site a forwarding client acts for. A destination refuses a remote
/// principal's request without the origin, so every forwarded body is built here.
pub(super) fn forwarded(
    body: Value,
    expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    origin_site_id: Option<&str>,
) -> Value {
    let mut body = with_expected_owner(body, expected_owner);
    if let Some(origin_site_id) = origin_site_id {
        body["required_origin_site_id"] = Value::String(origin_site_id.to_owned());
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_origin_is_carried_only_when_the_client_has_one() {
        let owner: ryeos_state::principal_id::PrincipalId =
            format!("pid:v1:{}", "e".repeat(64)).parse().unwrap();
        let with = forwarded(serde_json::json!({}), Some(&owner), Some("site:source"));
        assert_eq!(with["required_origin_site_id"], "site:source");
        assert_eq!(with["expected_owner"], owner.to_string());
        let without = forwarded(serde_json::json!({}), None, None);
        assert!(without.get("required_origin_site_id").is_none());
        assert!(without.get("expected_owner").is_none());
    }
}
