use super::*;

fn queued() -> QueuedAct {
    QueuedAct {
        schema: SCHEMA.to_owned(),
        act: QueuedActKind::Followup,
        acting_principal: "fp:aa".to_owned(),
        grant_digest: "d1".to_owned(),
        log_seq: 4,
        log_envelope_hash: "h1".to_owned(),
        owner_at_queue: "owner-a".to_owned(),
    }
}

fn holding() -> Held {
    Held {
        position: Ok(()),
        owner_now: Ok("owner-a".to_owned()),
        check: Ok(()),
    }
}

fn refused(code: &'static str) -> Result<(), LaunchRefusal> {
    Err(LaunchRefusal::Refused {
        code,
        message: "no".to_owned(),
    })
}

#[test]
fn a_act_whose_grant_and_owner_still_hold_is_delivered() {
    assert_eq!(judge(&queued(), holding()), Judgement::Delivered);
}

#[test]
fn a_revoked_expired_or_narrowed_grant_refuses_with_the_checks_own_code() {
    for code in ["grant_revoked", "grant_expired", "capability_not_covered"] {
        let held = Held {
            check: refused(code),
            ..holding()
        };
        assert_eq!(judge(&queued(), held), Judgement::Refused(code.to_owned()));
    }
}

#[test]
fn a_changed_owner_refuses() {
    let held = Held {
        owner_now: Ok("owner-b".to_owned()),
        ..holding()
    };
    assert_eq!(
        judge(&queued(), held),
        Judgement::Refused(ACT_OWNER_CHANGED.to_owned())
    );
}

#[test]
fn a_grant_position_that_no_longer_holds_refuses() {
    let held = Held {
        position: Err("the envelope differs".to_owned()),
        ..holding()
    };
    assert!(matches!(
        judge(&queued(), held),
        Judgement::Refused(code) if code.starts_with(ACT_GRANT_POSITION_LOST)
    ));
}

#[test]
fn a_failed_read_is_unavailable_never_refused_or_delivered() {
    let unreadable_check = Held {
        check: Err(LaunchRefusal::Unavailable("the grant file".to_owned())),
        ..holding()
    };
    assert!(matches!(
        judge(&queued(), unreadable_check),
        Judgement::Unavailable(_)
    ));
    let unreadable_owner = Held {
        owner_now: Err("the owner stamp".to_owned()),
        // A refusal elsewhere must not hide that a read failed.
        check: refused("grant_revoked"),
        ..holding()
    };
    assert!(matches!(
        judge(&queued(), unreadable_owner),
        Judgement::Unavailable(_)
    ));
}

#[test]
fn the_record_round_trips_and_refuses_unknown_fields() {
    let value = serde_json::to_value(queued()).unwrap();
    assert_eq!(
        serde_json::from_value::<QueuedAct>(value.clone()).unwrap(),
        queued()
    );
    let mut extra = value;
    extra["reason_text"] = json!("free words");
    assert!(serde_json::from_value::<QueuedAct>(extra).is_err());
}
