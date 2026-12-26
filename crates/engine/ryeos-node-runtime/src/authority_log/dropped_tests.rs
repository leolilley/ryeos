use super::*;
use crate::grant_body::PrincipalId;

fn entry(kind: &str, act: serde_json::Value) -> Entry {
    let actor: PrincipalId = format!("pid:v1:{}", "01".repeat(32)).parse().unwrap();
    let body = super::super::Body {
        actor,
        subject: None,
        act,
        before: None,
        after: None,
    };
    Entry {
        envelope: super::super::Envelope {
            seq: 7,
            prev: "0".repeat(64),
            entry_digest: body.digest().unwrap(),
            time: 1,
            kind: kind.to_owned(),
        },
        body: Some(body),
    }
}

fn files(changes: &[(&str, &str)]) -> serde_json::Value {
    serde_json::json!({
        "files": changes
            .iter()
            .map(|(file, change)| serde_json::json!({"file": file, "change": change, "before": null, "after": "a".repeat(64)}))
            .collect::<Vec<_>>()
    })
}

#[test]
fn each_file_an_act_changed_is_placed_and_given_its_step() {
    let grants = super::super::grant_keep::grants_dir();
    let grant = grants.join("abc.toml");
    let revoked = crate::grant_revocation::revocations_dir(&grants).join("x.toml");
    let act = dropped_act(
        0,
        Some(&entry(
            "anything",
            files(&[
                (grant.to_str().unwrap(), "put"),
                (grant.to_str().unwrap(), "remove"),
                (revoked.to_str().unwrap(), "put"),
                (".ryeos/node/roles/member.yaml", "put"),
                (".ryeos/node/policies", "tree"),
            ]),
        )),
    );
    let areas: Vec<&Area> = act.effects.iter().map(|effect| &effect.area).collect();
    assert_eq!(
        areas,
        [
            &Area::Grant {
                key: "fp:abc".to_owned()
            },
            &Area::Grant {
                key: "fp:abc".to_owned()
            },
            &Area::Revocation,
            &Area::NodeRole {
                name: "member.yaml".to_owned()
            },
            &Area::NodePolicies,
        ]
    );
    assert!(act.effects.iter().all(|effect| effect.no_repair.is_none()));
    assert!(act.effects[0].step.contains("issue it again"));
    assert!(act.effects[1].step.contains("stays ended"));
    assert!(act.effects[3].step.contains("sign-edit"));
}

#[test]
fn a_file_or_kind_the_repair_does_not_model_refuses_it_typed() {
    let other = dropped_act(
        0,
        Some(&entry(
            "bundle_install",
            files(&[(".ryeos/bundles/x", "tree")]),
        )),
    );
    assert_eq!(
        other.effects[0].no_repair,
        Some("authority_log_repair_unmodelled_file")
    );
    let grants = super::super::grant_keep::grants_dir();
    let reset = dropped_act(
        0,
        Some(&entry(
            "authorization_reset",
            files(&[(grants.to_str().unwrap(), "tree")]),
        )),
    );
    assert_eq!(
        reset.effects[0].no_repair,
        Some("authority_log_repair_grants_replaced")
    );
    for (kind, code) in [
        (TOP_UP_KIND, "authority_log_repair_drops_top_up"),
        (ROTATE_KIND, "authority_log_repair_drops_rotation"),
        (GENESIS_GRANT_KIND, "authority_log_break_in_genesis"),
    ] {
        let act = dropped_act(0, Some(&entry(kind, serde_json::json!({}))));
        assert_eq!(act.effects[0].no_repair, Some(code), "{kind}");
    }
}

#[test]
fn a_line_that_does_not_parse_refuses_the_repair_typed() {
    let act = dropped_act(42, None);
    assert_eq!(act.offset, 42);
    assert_eq!(act.seq, None);
    assert_eq!(
        act.effects[0].no_repair,
        Some("authority_log_repair_line_unknown")
    );
}
