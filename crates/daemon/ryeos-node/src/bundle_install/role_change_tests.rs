//! The first holder's role-change entry, in its shipped shape (kept, with a
//! socket condition), holds for a call made on this node's own machine and
//! not for one from a remote key.

use ryeos_node_runtime::act_applier::ActRefusal;
use ryeos_node_runtime::bundle_admission::{
    Installer, ROLE_CHANGE_NOT_AUTHORIZED, RoleChange, RoleChangeKind, judge_role_changes,
    role_change_capability,
};
use ryeos_node_runtime::condition::RequestFacts;
use ryeos_node_runtime::grant_body::PrincipalId;
use ryeos_node_runtime::role_gate::caller_grant_from;

fn first_holder_installer(local_socket: bool) -> Installer {
    let identity: PrincipalId = format!("pid:v1:{}", "cd".repeat(32)).parse().unwrap();
    let content = crate::init::genesis::first_holder_content(&identity, "full", None);
    let facts = RequestFacts {
        local_socket,
        ..RequestFacts::default()
    };
    // The role names nothing here: the entry judged is the grant's own.
    let grant = caller_grant_from(&content, Some(identity.clone()), &facts, |name| {
        ryeos_node_runtime::role::Role::parse(
            name,
            &serde_yaml::from_str(
                "capabilities: []\nexpiry_required: false\nnotice_before_end_days: 0\n\
                 data_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
            )
            .unwrap(),
        )
        .map_err(|error| panic!("role: {error:?}"))
    })
    .unwrap();
    Installer { identity, grant }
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
