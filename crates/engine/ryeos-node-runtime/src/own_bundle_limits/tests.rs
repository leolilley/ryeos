use super::*;

const INSTALL: &str = "ryeos.execute.service.bundle/install-own";

fn role(name: &str, capability: &str, scope: &str, limits: &[(&str, u64)]) -> Role {
    let limits = if limits.is_empty() {
        String::new()
    } else {
        let lines: String = limits
            .iter()
            .map(|(name, value)| format!("  {name}: {value}\n"))
            .collect();
        format!("limits:\n{lines}")
    };
    let body = format!(
        "capabilities:\n  - name: \"{capability}\"\n    scope: {scope}\n{limits}expiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n"
    );
    Role::parse(name, &serde_yaml::from_str(&body).unwrap()).unwrap()
}

const BOTH: [(&str, u64); 2] = [
    (OWN_BUNDLES_MAX_COUNT_LIMIT, 8),
    (OWN_BUNDLES_MAX_BYTES_LIMIT, 64 << 20),
];

#[test]
fn the_limits_are_the_largest_among_the_roles_that_give_the_capability() {
    let roles = [
        role("small", INSTALL, "own", &BOTH),
        role(
            "large",
            "*",
            "any",
            &[
                (OWN_BUNDLES_MAX_COUNT_LIMIT, 20),
                (OWN_BUNDLES_MAX_BYTES_LIMIT, 1 << 30),
            ],
        ),
        role(
            "elsewhere",
            "ryeos.execute.service.threads/list",
            "any",
            &BOTH,
        ),
    ];
    let limits = own_bundle_limits(&roles, INSTALL).unwrap();
    assert_eq!((limits.max_count, limits.max_bytes), (20, 1 << 30));
    assert_eq!(limits.role, "large");
}

#[test]
fn a_role_without_both_limits_leaves_them_missing_with_no_default() {
    let one = [role(
        "half",
        INSTALL,
        "own",
        &[(OWN_BUNDLES_MAX_COUNT_LIMIT, 8)],
    )];
    let refusal = own_bundle_limits(&one, INSTALL).unwrap_err();
    assert!(
        refusal.to_string().starts_with("own_bundle_limits_missing"),
        "{refusal}"
    );
    assert!(own_bundle_limits(&[], INSTALL).is_err());
}

#[test]
fn zero_is_a_limit_and_means_zero() {
    let roles = [role(
        "none",
        INSTALL,
        "own",
        &[
            (OWN_BUNDLES_MAX_COUNT_LIMIT, 0),
            (OWN_BUNDLES_MAX_BYTES_LIMIT, 0),
        ],
    )];
    let limits = own_bundle_limits(&roles, INSTALL).unwrap();
    assert_eq!((limits.max_count, limits.max_bytes), (0, 0));
}

#[test]
fn both_limits_are_names_a_role_may_carry() {
    for name in [OWN_BUNDLES_MAX_COUNT_LIMIT, OWN_BUNDLES_MAX_BYTES_LIMIT] {
        assert!(crate::role::DECLARED_LIMITS.contains(&name), "{name}");
    }
}
