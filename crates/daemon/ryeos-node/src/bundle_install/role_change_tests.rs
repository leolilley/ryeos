//! The first holder's role-change entry, in its shipped shape (kept, with a
//! socket condition), holds for a call made on this node's own machine and
//! not for one from a remote key; a role granting every capability does not
//! hold it.

use ryeos_node_runtime::act_applier::ActRefusal;
use ryeos_node_runtime::bundle_admission::{
    Installer, ROLE_CHANGE_NOT_AUTHORIZED, RoleChange, RoleChangeKind, judge_role_changes,
    role_change_capability,
};
use ryeos_node_runtime::condition::RequestFacts;
use ryeos_node_runtime::grant_body::PrincipalId;
use ryeos_node_runtime::role_gate::caller_grant_from;

const EMPTY_ROLE: &str = "capabilities: []\n";
/// Every capability at scope any, passed on, with no condition: wider than
/// the shipped full role, whose `*` entry also asks for custody.
const EVERYTHING_ROLE: &str = "capabilities:\n  - name: \"*\"\n    scope: any\n    pass_on: true\n";

fn first_holder_installer(local_socket: bool) -> Installer {
    installer(local_socket, true, EMPTY_ROLE)
}

/// The first holder's grant as shipped, with or without its own role-change
/// entry, naming a role whose capabilities are `role_capabilities`.
fn installer(local_socket: bool, own_entry: bool, role_capabilities: &str) -> Installer {
    let identity: PrincipalId = format!("pid:v1:{}", "cd".repeat(32)).parse().unwrap();
    let mut content = crate::init::genesis::first_holder_content(&identity, "full", None);
    if !own_entry {
        let before = content.capabilities.len();
        content
            .capabilities
            .retain(|entry| entry.name != role_change_capability());
        assert_eq!(
            content.capabilities.len(),
            before - 1,
            "the grant carries the entry once"
        );
    }
    let facts = RequestFacts {
        local_socket,
        ..RequestFacts::default()
    };
    let role = format!(
        "{role_capabilities}expiry_required: false\nnotice_before_end_days: 0\n\
         data_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n"
    );
    let grant = caller_grant_from(&content, Some(identity.clone()), &facts, |name| {
        ryeos_node_runtime::role::Role::parse(name, &serde_yaml::from_str(&role).unwrap())
            .map_err(|error| panic!("role: {error:?}"))
    })
    .unwrap();
    Installer { identity, grant }
}

fn reader_added() -> [RoleChange; 1] {
    [RoleChange {
        role: "reader.yaml".to_owned(),
        change: RoleChangeKind::Added,
        before: None,
        after: Some("ab".repeat(32)),
    }]
}

#[test]
fn a_role_granting_every_capability_does_not_hold_role_change() {
    let changes = reader_added();
    judge_role_changes(&installer(true, true, EVERYTHING_ROLE), &changes)
        .expect("the grant's own entry holds it");
    let ActRefusal::Refused { code, detail } =
        judge_role_changes(&installer(true, false, EVERYTHING_ROLE), &changes).unwrap_err()
    else {
        panic!("a typed refusal");
    };
    assert_eq!(code, ROLE_CHANGE_NOT_AUTHORIZED);
    assert!(detail.contains("`reader.yaml` (added)"), "{detail}");
    assert!(detail.contains(&role_change_capability()), "{detail}");
}

#[test]
fn the_shipped_role_change_entry_holds_on_this_machine_and_not_for_a_remote_key() {
    let changes = [RoleChange {
        role: "reader.yaml".to_owned(),
        change: RoleChangeKind::Added,
        before: None,
        after: Some("ab".repeat(32)),
    }];
    judge_role_changes(&first_holder_installer(true), &changes)
        .expect("a call on this node's own machine holds the entry");
    let ActRefusal::Refused { code, detail } =
        judge_role_changes(&first_holder_installer(false), &changes).unwrap_err()
    else {
        panic!("a typed refusal");
    };
    assert_eq!(code, ROLE_CHANGE_NOT_AUTHORIZED);
    assert!(detail.contains("`reader.yaml` (added)"), "{detail}");
    assert!(detail.contains(&role_change_capability()), "{detail}");
}
