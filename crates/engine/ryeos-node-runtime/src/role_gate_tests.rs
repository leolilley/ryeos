use super::*;
use crate::condition::RequestFacts;
use crate::grant_body::{GrantCapability, GrantContent};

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
fn a_named_role_adds_its_scope_any_capabilities_without_repeats() {
    let reader = role(
        "reader",
        &format!(
            "capabilities:\n  - name: {LIST}\n    scope: any\n  - name: {VAULT}\n    scope: any\nexpiry_required: false\n"
        ),
    );
    let scopes = gate_scopes_from(
        &grant(&["reader"], &[LIST]),
        &RequestFacts::default(),
        |name| {
            assert_eq!(name, "reader");
            Ok(reader.clone())
        },
    )
    .unwrap()
    .scopes;
    assert_eq!(scopes, vec![LIST.to_owned(), VAULT.to_owned()]);
}

#[test]
fn a_role_capability_is_read_only_at_scope_any_and_when_its_conditions_are_met() {
    let narrowed = role(
        "narrowed",
        &format!(
            "capabilities:\n  - name: {LIST}\n    scope: own\n  - name: {VAULT}\n    scope: any\n    conditions:\n      - fact: local_socket\n  - name: {SEAT}\n    scope: any\nexpiry_required: false\n"
        ),
    );
    let off_socket = gate_scopes_from(&grant(&["narrowed"], &[]), &RequestFacts::default(), |_| {
        Ok(narrowed.clone())
    })
    .unwrap();
    assert_eq!(off_socket.scopes, vec![SEAT.to_owned()]);
    assert_eq!(off_socket.withheld.len(), 1);
    let withheld = &off_socket.withheld[0];
    assert_eq!(
        (
            withheld.capability.as_str(),
            withheld.role.as_str(),
            withheld.unmet.fact
        ),
        (VAULT, "narrowed", "local_socket")
    );

    let on_socket = RequestFacts {
        local_socket: true,
        ..RequestFacts::default()
    };
    let met = gate_scopes_from(&grant(&["narrowed"], &[]), &on_socket, |_| {
        Ok(narrowed.clone())
    })
    .unwrap();
    assert_eq!(met.scopes, vec![VAULT.to_owned(), SEAT.to_owned()]);
    assert!(met.withheld.is_empty());
}

#[test]
fn a_grant_naming_a_missing_role_is_refused_with_a_code_naming_the_role() {
    let error = gate_scopes_from(
        &grant(&["gone"], &[LIST]),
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
    let ambiguous = gate_scopes_from(&grant(&["twice"], &[]), &RequestFacts::default(), |name| {
        Err(RoleRefusal::Source(RoleSourceRefusal::Ambiguous {
            name: name.to_owned(),
            first: "a".to_owned(),
            second: "b".to_owned(),
        }))
    })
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
    let scopes = gate_scopes_from(&content, &RequestFacts::default(), |_| {
        panic!("no role is read")
    })
    .unwrap()
    .scopes;
    assert_eq!(scopes, vec![LIST.to_owned()]);
}
