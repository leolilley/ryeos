use super::*;
use crate::condition::RequestFacts;
use crate::grant_body::{GrantCapability, GrantContent};
use ryeos_runtime::grant_check::{EntrySource, Judged, Scope};

const LIST: &str = "ryeos.execute.service.trust/list";
const VAULT: &str = "ryeos.execute.service.vault/list";
const SEAT: &str = "ryeos.execute.service.ui/seat";

fn role(name: &str, body: &str) -> Role {
    Role::parse(name, &serde_yaml::from_str(body).unwrap()).unwrap()
}

fn grant(roles: &[&str], direct: &[&str]) -> GrantContent {
    let names: Vec<String> = direct.iter().map(|name| (*name).to_owned()).collect();
    let mut grant = GrantContent::for_tests("roles", &names);
    grant.roles = roles.iter().map(|name| (*name).to_owned()).collect();
    grant
}

#[test]
fn a_named_role_adds_its_capabilities_and_the_handed_on_names_have_no_repeats() {
    let reader = role(
        "reader",
        &format!(
            "capabilities:\n  - name: {LIST}\n    scope: any\n  - name: {VAULT}\n    scope: any\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n"
        ),
    );
    let caller = caller_grant_from(
        &grant(&["reader"], &[LIST]),
        None,
        &RequestFacts::default(),
        |name| {
            assert_eq!(name, "reader");
            Ok(reader.clone())
        },
    )
    .unwrap();
    assert_eq!(caller.entries.len(), 3);
    assert_eq!(
        caller.unnarrowed_names(),
        vec![LIST.to_owned(), VAULT.to_owned()]
    );
}

#[test]
fn every_role_capability_is_an_entry_with_its_scope_and_judged_conditions() {
    let narrowed = role(
        "narrowed",
        &format!(
            "capabilities:\n  - name: {LIST}\n    scope: own\n  - name: {VAULT}\n    scope: any\n    conditions:\n      - fact: local_socket\n  - name: {SEAT}\n    scope: any\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n"
        ),
    );
    let off_socket = caller_grant_from(
        &grant(&["narrowed"], &[]),
        None,
        &RequestFacts::default(),
        |_| Ok(narrowed.clone()),
    )
    .unwrap();
    let source = EntrySource::Role {
        name: "narrowed".to_owned(),
    };
    assert_eq!(
        off_socket
            .entries
            .iter()
            .map(|entry| (
                entry.capability.as_str(),
                entry.scope.clone(),
                &entry.source
            ))
            .collect::<Vec<_>>(),
        vec![
            (LIST, Scope::Own, &source),
            (VAULT, Scope::Any, &source),
            (SEAT, Scope::Any, &source),
        ]
    );
    assert!(matches!(
        &off_socket.entries[1].conditions,
        Judged::Unmet { fact, .. } if fact == "local_socket"
    ));
    assert_eq!(off_socket.unnarrowed_names(), vec![SEAT.to_owned()]);

    let on_socket = RequestFacts {
        local_socket: true,
        ..RequestFacts::default()
    };
    let met = caller_grant_from(&grant(&["narrowed"], &[]), None, &on_socket, |_| {
        Ok(narrowed.clone())
    })
    .unwrap();
    assert_eq!(
        met.unnarrowed_names(),
        vec![VAULT.to_owned(), SEAT.to_owned()]
    );
}

#[test]
fn a_grant_naming_a_missing_role_is_refused_with_a_code_naming_the_role() {
    let error = caller_grant_from(
        &grant(&["gone"], &[LIST]),
        None,
        &RequestFacts::default(),
        |name| {
            Err(RoleRefusal::Source(RoleSourceRefusal::Unknown {
                name: name.to_owned(),
            }))
        },
    )
    .unwrap_err();
    assert_eq!(error.code(), "role_unknown");
    assert_eq!(error.role(), "gone");
    assert!(error.to_string().contains("`gone`"), "{error}");
}

#[test]
fn an_ambiguous_or_malformed_role_refuses_with_its_own_code() {
    let ambiguous = caller_grant_from(
        &grant(&["twice"], &[]),
        None,
        &RequestFacts::default(),
        |name| {
            Err(RoleRefusal::Source(RoleSourceRefusal::Ambiguous {
                name: name.to_owned(),
                first: "a".to_owned(),
                second: "b".to_owned(),
            }))
        },
    )
    .unwrap_err();
    assert_eq!(ambiguous.code(), "role_ambiguous");

    let malformed = Role::parse("bad", &serde_yaml::from_str("capabilities: []\n").unwrap())
        .map_err(|error| RoleRefusal::Field {
            role: "bad".to_owned(),
            error,
        })
        .unwrap_err();
    assert_eq!(malformed.code(), "role_field_invalid");
    assert_eq!(malformed.role(), "bad");
}

#[test]
fn a_grant_naming_no_role_reads_none() {
    let direct = GrantCapability::any(LIST);
    let mut content = grant(&[], &[]);
    content.capabilities = vec![direct];
    let caller = caller_grant_from(&content, None, &RequestFacts::default(), |_| {
        panic!("no role is read")
    })
    .unwrap();
    assert_eq!(caller.unnarrowed_names(), vec![LIST.to_owned()]);
}

/// The shipped full role, as its bundle ships it.
fn shipped_full_role() -> Role {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|path| path.join("bundles").is_dir())
        .expect("workspace root with bundles/")
        .to_path_buf();
    let raw = std::fs::read_to_string(root.join("bundles/core/.ryeos/node/roles/full.yaml"))
        .expect("the shipped full role");
    role("full", &lillux::signature::strip_signature_lines(&raw))
}

#[test]
fn a_genesis_grant_under_the_full_role_admits_a_capability_no_bundle_named_when_it_was_written() {
    use crate::condition::{Condition, CustodyProof, KeyCustody};
    use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
    use ryeos_runtime::grant_check::Target;

    let full = shipped_full_role();
    let mut genesis = grant(&["full"], &[]);
    genesis.conditions = vec![Condition::Custody {
        accepted: vec![KeyCustody::NodeVolumeFile],
    }];
    // A capability of a bundle installed after the role item was written.
    let later = "ryeos.execute.service.installed-later/act";
    let found = RequestFacts {
        custody: Some((KeyCustody::NodeVolumeFile, CustodyProof::FoundByNode)),
        ..RequestFacts::default()
    };
    let caller = caller_grant_from(&genesis, None, &found, |_| Ok(full.clone())).unwrap();
    Authorizer::new()
        .check(
            &caller,
            &AuthorizationPolicy::require(later),
            &Target::undeclared(),
        )
        .expect("the full role's wildcard admits a capability named after it was written");

    // A key whose custody the node cannot find is refused under it.
    let stated = RequestFacts {
        custody: Some((KeyCustody::NodeVolumeFile, CustodyProof::StatedAtGenesis)),
        ..RequestFacts::default()
    };
    let caller = caller_grant_from(&genesis, None, &stated, |_| Ok(full.clone())).unwrap();
    let refusal = Authorizer::new()
        .check(
            &caller,
            &AuthorizationPolicy::require(later),
            &Target::undeclared(),
        )
        .unwrap_err();
    assert_eq!(refusal.code(), "condition_unmet");
}

/// A service item that declares an exact grant is met only by an entry that
/// names it, and that entry's `local_socket` condition is judged by the grant.
#[test]
fn an_exact_grant_capability_works_on_the_machine_and_only_there_unless_the_entry_has_no_condition()
{
    use crate::condition::Condition;
    use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
    use ryeos_runtime::grant_check::Target;

    const STRANDED: &str = "ryeos.execute.service.external-content/stranded";
    let star = role(
        "star",
        "capabilities:\n  - name: \"*\"\n    scope: any\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
    );
    let check = |grant: &GrantContent, local_socket: bool| {
        let facts = RequestFacts {
            local_socket,
            ..RequestFacts::default()
        };
        let caller = caller_grant_from(grant, None, &facts, |_| Ok(star.clone())).unwrap();
        Authorizer::new()
            .check(
                &caller,
                &AuthorizationPolicy::require_all_exact(&[STRANDED]),
                &Target::undeclared(),
            )
            .map(|_| ())
            .map_err(|refusal| refusal.code())
    };

    let mut star_only = grant(&["star"], &[]);
    star_only.capabilities.clear();
    assert_eq!(check(&star_only, true), Err("capability_missing"));
    let message = {
        let facts = RequestFacts::default();
        let caller = caller_grant_from(&star_only, None, &facts, |_| Ok(star.clone())).unwrap();
        Authorizer::new()
            .check(
                &caller,
                &AuthorizationPolicy::require_all_exact(&[STRANDED]),
                &Target::undeclared(),
            )
            .unwrap_err()
            .to_string()
    };
    assert!(
        message.contains(STRANDED) && message.contains("names it exactly"),
        "{message}"
    );

    let mut local = grant(&["star"], &[]);
    local.capabilities = vec![
        GrantCapability::any(STRANDED)
            .kept()
            .when(Condition::LocalSocket {}),
    ];
    assert_eq!(check(&local, true), Ok(()));
    assert_eq!(check(&local, false), Err("condition_unmet"));

    let mut anywhere = grant(&["star"], &[]);
    anywhere.capabilities = vec![GrantCapability::any(STRANDED)];
    assert_eq!(check(&anywhere, false), Ok(()));
}

const PLAIN: &str = "capabilities: []\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\n";

fn read_planted(name: &str, planted: &[(&str, String)]) -> Result<Role, RoleRefusal> {
    Role::read_through(name, |wanted| {
        planted
            .iter()
            .find(|(planted_name, _)| *planted_name == wanted)
            .map(|(_, body)| serde_yaml::from_str(body).unwrap())
            .ok_or_else(|| RoleSourceRefusal::Unknown {
                name: wanted.to_owned(),
            })
    })
}

#[test]
fn a_leaver_role_that_is_not_installed_refuses_the_role_naming_it() {
    let refused = read_planted(
        "member",
        &[("member", format!("{PLAIN}leaver_role: gone\n"))],
    )
    .unwrap_err();
    assert_eq!(refused.role(), "member");
    let text = refused.to_string();
    assert!(
        text.contains("leaver_role") && text.contains("`gone`"),
        "{text}"
    );
}

#[test]
fn a_leaver_role_that_names_a_leaver_role_of_its_own_is_refused() {
    let planted = [
        ("member", format!("{PLAIN}leaver_role: leaver\n")),
        ("leaver", format!("{PLAIN}leaver_role: other\n")),
        ("other", format!("{PLAIN}leaver_role: none\n")),
    ];
    let refused = read_planted("member", &planted).unwrap_err();
    assert_eq!(refused.role(), "member");
    let text = refused.to_string();
    assert!(
        text.contains("leaver_role") && text.contains("names a leaver role of its own"),
        "{text}"
    );
    let planted = [
        ("member", format!("{PLAIN}leaver_role: leaver\n")),
        ("leaver", format!("{PLAIN}leaver_role: none\n")),
    ];
    assert!(read_planted("member", &planted).is_ok());
}

fn member_body(data_period_days: u64, leaver: &str) -> String {
    format!(
        "capabilities: []\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: {data_period_days}\nallow_short_notice_end: false\nleaver_role: {leaver}\n"
    )
}

fn standing(grant: &GrantContent, ends_at: Option<u64>, now: u64) -> Standing {
    standing_at(grant, ends_at, now, |name| {
        let (days, leaver) = match name {
            "short" => (1, "reader"),
            "long" => (10, "exporter"),
            "keeps-nothing" => (30, "none"),
            other => panic!("unplanted role {other}"),
        };
        Ok(role(name, &member_body(days, leaver)))
    })
    .unwrap()
}

#[test]
fn a_grant_is_itself_until_its_recorded_end_and_a_lapse_is_not_an_end() {
    let grant = grant(&["short"], &[LIST]);
    assert_eq!(standing(&grant, None, 5_000_000), Standing::Whole);
    assert_eq!(standing(&grant, Some(1_000), 999), Standing::Whole);
}

#[test]
fn from_the_end_a_grant_holds_only_the_leaver_roles_of_roles_inside_their_data_period() {
    let grant = grant(&["short", "long"], &[LIST]);
    let day = 86_400;
    let Standing::Leaver(both) = standing(&grant, Some(1_000), 1_000) else {
        panic!("leaver expected at the end instant");
    };
    assert_eq!(both.roles, vec!["exporter".to_owned(), "reader".to_owned()]);
    assert!(
        both.capabilities.is_empty(),
        "direct capabilities stop at the end"
    );
    let Standing::Leaver(only_long) = standing(&grant, Some(1_000), 1_000 + 2 * day) else {
        panic!("the longer data period still runs");
    };
    assert_eq!(only_long.roles, vec!["exporter".to_owned()]);
    assert_eq!(
        standing(&grant, Some(1_000), 1_000 + 10 * day),
        Standing::Over
    );
}

#[test]
fn a_role_naming_no_leaver_role_or_a_grant_naming_no_role_keeps_nothing_after_the_end() {
    assert_eq!(
        standing(&grant(&["keeps-nothing"], &[LIST]), Some(1_000), 1_000),
        Standing::Over
    );
    assert_eq!(
        standing(&grant(&[], &[LIST]), Some(1_000), 1_000),
        Standing::Over
    );
}

fn noticed(name: &str, notice_days: u64, allow_short: bool) -> Role {
    role(
        name,
        &format!(
            "capabilities: []\nexpiry_required: false\nnotice_before_end_days: {notice_days}\ndata_period_days: 0\nallow_short_notice_end: {allow_short}\nleaver_role: none\n"
        ),
    )
}

#[test]
fn an_end_with_less_notice_than_a_role_requires_is_refused_naming_role_and_days() {
    let day = 86_400;
    let roles = [noticed("lenient", 30, true), noticed("strict", 14, false)];
    let refused = ensure_end_notice(&roles, 1_000 + 13 * day, 1_000).unwrap_err();
    assert_eq!(refused.code(), "grant_end_notice_too_short");
    let text = refused.to_string();
    assert!(text.contains("strict") && text.contains("14"), "{text}");
    assert!(ensure_end_notice(&roles, 1_000 + 14 * day, 1_000).is_ok());
}

#[test]
fn zero_notice_and_a_role_allowing_short_notice_never_refuse() {
    assert!(ensure_end_notice(&[noticed("none", 0, false)], 1_000, 1_000).is_ok());
    assert!(ensure_end_notice(&[noticed("lenient", 30, true)], 1_000, 1_000).is_ok());
    assert!(ensure_end_notice(&[], 1_000, 1_000).is_ok());
}

/// `bundle/verify` reads host paths the request names, so it is an exact-grant
/// service: the entry a first holder holds counts on the local socket and
/// nowhere else, and a wildcard never meets it.
#[test]
fn bundle_verify_is_met_on_the_local_socket_by_its_named_entry_and_by_no_other() {
    use crate::condition::Condition;
    use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
    use ryeos_runtime::grant_check::Target;

    const VERIFY: &str = "ryeos.execute.service.bundle/verify";
    let check = |grant: &GrantContent, local_socket: bool| {
        let facts = RequestFacts {
            local_socket,
            ..RequestFacts::default()
        };
        let caller = caller_grant_from(grant, None, &facts, |_| unreachable!("no role")).unwrap();
        Authorizer::new()
            .check(
                &caller,
                &AuthorizationPolicy::require_all_exact(&[VERIFY]),
                &Target::undeclared(),
            )
            .map(|_| ())
            .map_err(|refusal| refusal.code())
    };
    let mut named = grant(&[], &[]);
    named.capabilities = vec![
        GrantCapability::any(VERIFY)
            .kept()
            .when(Condition::LocalSocket {}),
    ];
    assert_eq!(check(&named, true), Ok(()));
    assert_eq!(check(&named, false), Err("condition_unmet"));
    let mut wildcard = grant(&[], &[]);
    wildcard.capabilities = vec![GrantCapability::any("*")];
    assert_eq!(check(&wildcard, true), Err("capability_missing"));
}

const OPEN_ROLE_TAIL: &str = "expiry_required: true\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n";

fn open_role(extra: &str) -> Role {
    role(
        "first-contact",
        &format!("capabilities:\n  - name: {LIST}\n    scope: any\n{extra}{OPEN_ROLE_TAIL}"),
    )
}

#[test]
fn an_open_role_states_its_window_bound_and_lifetime() {
    let bound = open_grant_bound(&open_role(
        "limits:\n  open_grants_per_window: 3\n  open_grants_window_secs: 60\nlifetime_secs: 3600\n",
    ))
    .unwrap();
    assert_eq!(
        bound,
        OpenGrantBound {
            per_window: 3,
            window_secs: 60,
            lifetime_secs: 3600,
        }
    );
}

#[test]
fn an_open_role_without_its_bound_is_refused_naming_the_field() {
    for (extra, field) in [
        (
            "limits:\n  open_grants_window_secs: 60\nlifetime_secs: 3600\n",
            "limits.open_grants_per_window",
        ),
        (
            "limits:\n  open_grants_per_window: 0\n  open_grants_window_secs: 60\nlifetime_secs: 3600\n",
            "limits.open_grants_per_window",
        ),
        (
            "limits:\n  open_grants_per_window: 3\nlifetime_secs: 3600\n",
            "limits.open_grants_window_secs",
        ),
        (
            "limits:\n  open_grants_per_window: 3\n  open_grants_window_secs: 60\n",
            "lifetime_secs",
        ),
        (
            "limits:\n  open_grants_per_window: 3\n  open_grants_window_secs: 60\nlifetime_secs: none\n",
            "lifetime_secs",
        ),
    ] {
        let error = open_grant_bound(&open_role(extra)).unwrap_err().to_string();
        assert!(error.starts_with(CALLER_ROLE_OPEN_LIMIT_MISSING), "{error}");
        assert!(error.contains(&format!("`{field}`")), "{error}");
        assert!(error.contains("first-contact"), "{error}");
    }
}

#[test]
fn the_open_limits_are_declared_so_a_role_may_state_them() {
    open_role(
        "limits:\n  open_grants_per_window: 3\n  open_grants_window_secs: 60\nlifetime_secs: 3600\n",
    )
    .refuse_undeclared_limits()
    .unwrap();
}

const CEILING_TAIL: &str = "expiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n";

fn entries(name: &str, entries: &str) -> Role {
    role(name, &format!("capabilities:\n{entries}{CEILING_TAIL}"))
}

/// The ceiling: `LIST` at scope any only on the local socket and passable,
/// and `VAULT` at scope own, not passable.
fn ceiling() -> Role {
    entries(
        "ceiling",
        &format!(
            "  - name: {LIST}\n    scope: any\n    conditions:\n      - fact: local_socket\n    pass_on: true\n  - name: {VAULT}\n    scope: own\n"
        ),
    )
}

#[test]
fn a_role_the_ceiling_holds_entry_for_entry_is_within_it() {
    assert!(entry_beyond_ceiling(&ceiling(), &ceiling()).is_none());
    // Fewer entries, a passable entry not passed on, and an added condition
    // are each narrower.
    let narrower = entries(
        "narrower",
        &format!(
            "  - name: {LIST}\n    scope: any\n    conditions:\n      - fact: local_socket\n      - fact: custody\n        accepted: [file]\n"
        ),
    );
    assert!(entry_beyond_ceiling(&ceiling(), &narrower).is_none());
    let own_only = entries("own-only", &format!("  - name: {VAULT}\n    scope: own\n"));
    assert!(entry_beyond_ceiling(&ceiling(), &own_only).is_none());
}

#[test]
fn a_dropped_condition_a_widened_scope_or_an_added_pass_on_is_beyond_the_ceiling() {
    for (what, role, beyond) in [
        (
            "dropped condition",
            entries("dropped", &format!("  - name: {LIST}\n    scope: any\n")),
            LIST,
        ),
        (
            "widened scope",
            entries("widened", &format!("  - name: {VAULT}\n    scope: any\n")),
            VAULT,
        ),
        (
            "added pass-on",
            entries(
                "passing",
                &format!("  - name: {VAULT}\n    scope: own\n    pass_on: true\n"),
            ),
            VAULT,
        ),
        (
            "a capability the ceiling lacks",
            entries("seat", &format!("  - name: {SEAT}\n    scope: any\n")),
            SEAT,
        ),
    ] {
        let entry = entry_beyond_ceiling(&ceiling(), &role).unwrap_or_else(|| panic!("{what}"));
        assert_eq!(entry.name, beyond, "{what}");
    }
}
