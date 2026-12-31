//! The reader answers what the one check answers: every envelope to any
//! caller holding the read, each body only to its parties' readers.

use ryeos_node_runtime::authority_log::trim::Retention;
use ryeos_node_runtime::authority_log::{AuthorityLog, Body};
use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};
use ryeos_runtime::grant_check::{CallerGrant, EntrySource, GrantEntry, Judged, Scope};
use ryeos_state::principal_id::PrincipalId;
use serde_json::Value;

use super::{CAPABILITY, answer};
use crate::handlers::service_bounds::max_items_of;

const BOUND: usize = 1000;

const RETENTION: Retention = Retention {
    body_retention_secs: 86_400,
    envelope_retention_secs: 86_400,
    max_bytes: 1 << 20,
};

fn pid(digit: char) -> PrincipalId {
    format!("pid:v1:{}", digit.to_string().repeat(64))
        .parse()
        .unwrap()
}

fn holding(identity: &PrincipalId, scope: Scope) -> CallerGrant {
    CallerGrant {
        identity: Some(identity.clone()),
        entries: vec![GrantEntry {
            capability: CAPABILITY.to_owned(),
            scope,
            resources: None,
            conditions: Judged::Met,
            source: EntrySource::Direct,
        }],
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A log of three acts: the node grants to a, a acts on b, b acts alone.
fn planted(root: &std::path::Path) -> AuthorityLog {
    let lock = StateLock::acquire(&default_lock_path(root)).unwrap();
    let key = lillux::crypto::signing_key_from_seed(&[9; 32]);
    let mut log = AuthorityLog::open(root, &lock, &key, &RETENTION, now()).unwrap();
    for (n, (actor, subject)) in [
        (pid('e'), Some(pid('a'))),
        (pid('a'), Some(pid('b'))),
        (pid('b'), None),
    ]
    .into_iter()
    .enumerate()
    {
        log.append(
            &lock,
            &key,
            &RETENTION,
            now(),
            "grant_issue",
            Body {
                actor,
                subject,
                act: serde_json::json!({"n": n}),
                before: None,
                after: None,
            },
        )
        .unwrap();
    }
    drop(log);
    AuthorityLog::open_read(root, &key.public_key()).unwrap()
}

fn states(answer: &Value) -> Vec<&str> {
    answer["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["body"]["state"].as_str().unwrap())
        .collect()
}

#[test]
fn every_reader_gets_every_envelope_and_only_the_bodies_the_one_check_admits() {
    let root = tempfile::tempdir().unwrap();
    let log = planted(root.path());
    let (a, b, c) = (pid('a'), pid('b'), pid('c'));

    let as_a = answer(
        &log,
        1,
        Some(1000),
        BOUND,
        Some(&holding(&a, Scope::Own)),
        &[],
    )
    .unwrap();
    let as_b = answer(
        &log,
        1,
        Some(1000),
        BOUND,
        Some(&holding(&b, Scope::Own)),
        &[],
    )
    .unwrap();
    let as_c = answer(
        &log,
        1,
        Some(1000),
        BOUND,
        Some(&holding(&c, Scope::Own)),
        &[],
    )
    .unwrap();
    // The gate hands a scope-any capability on as a name in the scope list,
    // beside the grant (the grant keeps only its narrowed entries there).
    let as_any = answer(
        &log,
        1,
        Some(1000),
        BOUND,
        Some(&holding(&c, Scope::Any)),
        &[CAPABILITY.to_owned()],
    )
    .unwrap();
    let as_carried = answer(&log, 1, Some(1000), BOUND, None, &[CAPABILITY.to_owned()]).unwrap();
    let named = Scope::NamedOwners(vec![b.clone()]);
    let as_named = answer(&log, 1, Some(1000), BOUND, Some(&holding(&c, named)), &[]).unwrap();
    let bare = CallerGrant {
        identity: Some(a.clone()),
        entries: Vec::new(),
    };
    let as_bare = answer(&log, 1, Some(1000), BOUND, Some(&bare), &[]).unwrap();

    // The envelopes and the head are the same whoever asks.
    let fetched = log.fetch_from(1).unwrap();
    for each in [
        &as_a,
        &as_b,
        &as_c,
        &as_any,
        &as_carried,
        &as_named,
        &as_bare,
    ] {
        assert_eq!(each["head"], serde_json::to_value(&fetched.head).unwrap());
        let envelopes: Vec<_> = each["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["envelope"].clone())
            .collect();
        assert_eq!(
            envelopes,
            serde_json::to_value(&fetched.envelopes)
                .unwrap()
                .as_array()
                .unwrap()
                .clone()
        );
    }

    // A body is shown where the caller's own identity is a party (scope
    // own), where a named owner is (named owners), or everywhere (scope any).
    assert_eq!(states(&as_a), ["shown", "shown", "withheld"]);
    assert_eq!(states(&as_b), ["withheld", "shown", "shown"]);
    assert_eq!(states(&as_c), ["withheld", "withheld", "withheld"]);
    assert_eq!(states(&as_named), ["withheld", "shown", "shown"]);
    assert_eq!(states(&as_any), ["shown", "shown", "shown"]);
    assert_eq!(states(&as_carried), ["shown", "shown", "shown"]);
    assert_eq!(states(&as_bare), ["withheld", "withheld", "withheld"]);
    assert_eq!(
        as_a["entries"][1]["body"]["body"],
        serde_json::to_value(log.entries()[1].body.as_ref().unwrap()).unwrap()
    );
}

#[test]
fn a_pinned_reader_gets_the_envelopes_from_its_pin_and_is_told_of_more() {
    let root = tempfile::tempdir().unwrap();
    let log = planted(root.path());
    let any = holding(&pid('c'), Scope::Any);
    let page = answer(
        &log,
        2,
        Some(1),
        BOUND,
        Some(&any),
        &[CAPABILITY.to_owned()],
    )
    .unwrap();
    assert_eq!(page["entries"].as_array().unwrap().len(), 1);
    assert_eq!(page["entries"][0]["envelope"]["seq"], 2);
    assert_eq!(page["more"], true);
    let rest = answer(&log, 3, None, BOUND, Some(&any), &[CAPABILITY.to_owned()]).unwrap();
    assert_eq!(rest["more"], false);
}

#[test]
fn a_log_with_no_signed_head_is_refused_typed() {
    let root = tempfile::tempdir().unwrap();
    let key = lillux::crypto::signing_key_from_seed(&[9; 32]);
    let log = AuthorityLog::open_read(root.path(), &key.public_key()).unwrap();
    let error = answer(&log, 1, Some(1000), BOUND, None, &[CAPABILITY.to_owned()]).unwrap_err();
    assert!(
        format!("{error:?}").contains("authority_log_unsigned"),
        "{error:?}"
    );
}

#[test]
fn the_page_bound_is_the_signed_items_max_items_and_a_limit_past_it_is_refused() {
    let item = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/core/.ryeos/services/authority-log/read.yaml");
    let item: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(item).unwrap()).unwrap();
    let disclosure = serde_json::to_value(&item["disclosure"]).unwrap();
    let bound = max_items_of(Some(&disclosure)).unwrap();
    assert_eq!(bound, BOUND);

    let root = tempfile::tempdir().unwrap();
    let log = planted(root.path());
    let any = holding(&pid('c'), Scope::Any);
    for limit in [0, 3] {
        let error = answer(
            &log,
            1,
            Some(limit),
            2,
            Some(&any),
            &[CAPABILITY.to_owned()],
        )
        .unwrap_err();
        let shown = format!("{error:?}");
        assert!(
            shown.contains("authority_log_limit_out_of_range"),
            "{shown}"
        );
        assert!(shown.contains("between 1 and 2"), "{shown}");
    }
    let page = answer(&log, 1, None, 2, Some(&any), &[CAPABILITY.to_owned()]).unwrap();
    assert_eq!(page["entries"].as_array().unwrap().len(), 2);
    assert_eq!(page["more"], true);
}
