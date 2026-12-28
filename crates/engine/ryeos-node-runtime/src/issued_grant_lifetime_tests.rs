use super::*;

fn role(name: &str, capability: &str, scope: &str, limit: Option<u64>) -> Role {
    let limits = limit
        .map(|secs| format!("limits:\n  {ISSUED_GRANT_LIFETIME_LIMIT}: {secs}\n"))
        .unwrap_or_default();
    let body = format!(
        "capabilities:\n  - name: \"{capability}\"\n    scope: {scope}\n{limits}expiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n"
    );
    Role::parse(name, &serde_yaml::from_str(&body).unwrap()).unwrap()
}

const ISSUE: &str = "ryeos.execute.service.identity/authorize-key";

#[test]
fn the_limit_is_the_largest_among_the_roles_that_give_the_capability() {
    let roles = [
        role("small", ISSUE, "any", Some(3_600)),
        role("large", "*", "any", Some(86_400)),
        role(
            "elsewhere",
            "ryeos.execute.service.threads/list",
            "any",
            Some(999_999),
        ),
    ];
    let limit = issued_grant_limit(&roles, ISSUE, &GrantScope::Any).unwrap();
    assert_eq!((limit.secs, limit.role.as_str()), (86_400, "large"));
}

#[test]
fn a_role_that_gives_the_capability_at_scope_own_counts_only_for_an_act_at_scope_own() {
    let roles = [role("own", ISSUE, "own", Some(60))];
    assert_eq!(
        issued_grant_limit(&roles, ISSUE, &GrantScope::Own)
            .unwrap()
            .secs,
        60
    );
    assert!(issued_grant_limit(&roles, ISSUE, &GrantScope::Any).is_err());
}

#[test]
fn a_role_that_sets_no_limit_leaves_the_limit_missing_with_no_default() {
    let roles = [role("silent", ISSUE, "any", None)];
    let refusal = issued_grant_limit(&roles, ISSUE, &GrantScope::Any).unwrap_err();
    assert!(
        refusal
            .to_string()
            .starts_with("issued_grant_lifetime_limit_missing"),
        "{refusal}"
    );
    assert!(issued_grant_limit(&[], ISSUE, &GrantScope::Any).is_err());
}

#[test]
fn an_absent_request_is_the_limit_and_zero_and_over_limit_requests_are_refused() {
    let limit = IssuedGrantLimit {
        secs: 100,
        role: "r".to_owned(),
        grants_cap: None,
    };
    assert_eq!(
        expiry_within(&limit, None, 1_000).unwrap(),
        GrantExpiry::At(1_100)
    );
    assert_eq!(
        expiry_within(&limit, Some(60), 1_000).unwrap(),
        GrantExpiry::At(1_060)
    );
    assert_eq!(
        expiry_within(&limit, Some(0), 1_000).unwrap_err(),
        GrantLifetimeError::Zero
    );
    let over = expiry_within(&limit, Some(101), 1_000).unwrap_err();
    assert_eq!(over.code(), "grant_lifetime_exceeds_policy");
    assert!(over.to_string().contains("role `r`"), "{over}");
}

#[test]
fn a_stopped_node_grant_states_its_lifetime_and_never_outlives_its_signer() {
    assert_eq!(
        expiry_stated(None, GrantExpiry::None, 1_000).unwrap_err(),
        StatedLifetimeError::Required
    );
    assert_eq!(
        expiry_stated(Some(0), GrantExpiry::None, 1_000).unwrap_err(),
        StatedLifetimeError::Zero
    );
    // An endless signer grant leaves the stated lifetime the only bound.
    assert_eq!(
        expiry_stated(Some(60), GrantExpiry::None, 1_000).unwrap(),
        GrantExpiry::At(1_060)
    );
    assert_eq!(
        expiry_stated(Some(60), GrantExpiry::At(1_060), 1_000).unwrap(),
        GrantExpiry::At(1_060)
    );
    let beyond = expiry_stated(Some(61), GrantExpiry::At(1_060), 1_000).unwrap_err();
    assert_eq!(beyond.code(), "offline_grant_lifetime_beyond_signer");
}

fn role_with_cap(name: &str, cap: Option<u64>) -> Role {
    let cap = cap
        .map(|cap| format!("  {ISSUED_GRANTS_CAP_LIMIT}: {cap}\n"))
        .unwrap_or_default();
    let body = format!(
        "capabilities:\n  - name: \"{ISSUE}\"\n    scope: any\nlimits:\n  {ISSUED_GRANT_LIFETIME_LIMIT}: 60\n{cap}expiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n"
    );
    Role::parse(name, &serde_yaml::from_str(&body).unwrap()).unwrap()
}

#[test]
fn the_grants_cap_is_the_best_of_the_roles_and_an_uncapped_role_leaves_none() {
    let capped = [role_with_cap("a", Some(2)), role_with_cap("b", Some(5))];
    let limit = issued_grant_limit(&capped, ISSUE, &GrantScope::Any).unwrap();
    assert_eq!(limit.grants_cap, Some((5, "b".to_owned())));

    let mixed = [role_with_cap("a", Some(2)), role_with_cap("free", None)];
    let limit = issued_grant_limit(&mixed, ISSUE, &GrantScope::Any).unwrap();
    assert_eq!(limit.grants_cap, None);
}
