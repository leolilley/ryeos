//! A broken authority log is repaired by the signed stopped-node operation:
//! the log truncated at the break the check named, one repair entry carrying
//! the signed request written there, and a rerun of the same request
//! returning what it made.

use super::*;

fn log_path(fx: &Fixture) -> std::path::PathBuf {
    ryeos_node_runtime::authority_log::authority_log_dir(fx.path()).join("log.jsonl")
}

/// The operator's first grant as a node's genesis logs it.
fn log_operator_genesis(fx: &Fixture) {
    let key = format!("fp:{}", fingerprint(&fx.operator));
    let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(fx.path()),
    )
    .unwrap();
    let identity = ryeos_node_runtime::grant_body::test_identity();
    ryeos_node_runtime::act_applier::Applier {
        authorized_keys_dir: None,
        app_root: fx.path(),
        held: &lock,
        node_key: fx.node.signing_key(),
        retention: Some(&ryeos_node_runtime::authority_log::trim::Retention {
            body_retention_secs: 86_400,
            envelope_retention_secs: 86_400,
            max_bytes: 1 << 30,
        }),
        now: lillux::time::unix_secs_now(),
    }
    .genesis(vec![ryeos_node_runtime::authority_log::Body {
        actor: identity.clone(),
        subject: Some(identity),
        act: json!({"issue": "genesis", "key": key, "role": "full"}),
        before: None,
        after: Some(fx.grant_digest_of(&fx.operator)),
    }])
    .unwrap();
}

/// The operator's genesis entry and two grants, then the link of the last
/// entry broken.
fn broken_log(fx: &Fixture) {
    log_operator_genesis(fx);
    for _ in 0..2 {
        let peer = lillux::crypto::generate_signing_key();
        let report = apply_grant(
            fx,
            grant_arguments(
                &peer,
                &["ryeos.execute.service.objects/get"],
                "remote_principal",
                false,
            ),
        );
        assert_eq!(report.applied.len(), 1, "{:?}", report.refused);
    }
    let mut stored: Vec<String> = std::fs::read_to_string(log_path(fx))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let last = stored.len() - 1;
    let mut entry: Value = serde_json::from_str(&stored[last]).unwrap();
    entry["envelope"]["prev"] = json!("0".repeat(64));
    stored[last] = serde_json::to_string(&entry).unwrap();
    std::fs::write(log_path(fx), format!("{}\n", stored.join("\n"))).unwrap();
}

fn repair_arguments(fx: &Fixture) -> Value {
    let examined =
        ryeos_node_runtime::authority_log::examine::examine(fx.path(), fx.node.verifying_key())
            .unwrap();
    let broken = examined.broken.expect("a break");
    assert!(broken.no_repair.is_empty(), "{:?}", broken.no_repair);
    json!({
        "truncate_at": broken.truncate_at,
        "kept_hash": broken.kept_hash.unwrap(),
        "dropped_digest": broken.dropped.digest,
    })
}

#[test]
fn the_operator_repairs_a_broken_log_and_the_repair_is_one_logged_act() {
    let fx = fixture();
    broken_log(&fx);
    let arguments = repair_arguments(&fx);
    let request = fx.sign(fx.body("node.authority-log.repair", arguments.clone()));
    let digest = request.digest().unwrap();
    fx.drop_request(&request);
    let report = fx.run();
    assert_eq!(
        report.applied.len(),
        1,
        "{:?} {:?}",
        report.refused,
        report.stopped
    );
    let log = ryeos_node_runtime::authority_log::AuthorityLog::open_read(
        fx.path(),
        fx.node.verifying_key(),
    )
    .unwrap();
    let last = log.entries().last().unwrap();
    assert_eq!(
        last.envelope.kind,
        ryeos_node_runtime::authority_log::repair::REPAIR_KIND
    );
    assert_eq!(
        last.envelope.seq,
        arguments["truncate_at"].as_u64().unwrap()
    );
    let act = &last.body.as_ref().unwrap().act;
    assert_eq!(act["request_digest"], digest);
    assert_eq!(
        act["request"]["body"]["operation"],
        "node.authority-log.repair"
    );
    assert_eq!(log.head().unwrap().body.seq, last.envelope.seq);
}

#[test]
fn a_repair_naming_the_wrong_position_is_refused_and_changes_nothing() {
    let fx = fixture();
    broken_log(&fx);
    let mut arguments = repair_arguments(&fx);
    arguments["truncate_at"] = json!(arguments["truncate_at"].as_u64().unwrap() - 1);
    let before = std::fs::read(log_path(&fx)).unwrap();
    fx.drop_request(&fx.sign(fx.body("node.authority-log.repair", arguments)));
    let report = fx.run();
    assert!(report.applied.is_empty());
    let stopped = format!("{:?}", report.stopped);
    assert!(
        stopped.contains("authority_log_repair_position_differs"),
        "{stopped}"
    );
    assert_eq!(std::fs::read(log_path(&fx)).unwrap(), before);
}

#[test]
fn a_dropped_withdrawal_leaves_the_grant_ended_and_the_repaired_log_sound() {
    let fx = fixture();
    log_operator_genesis(&fx);
    let (key, _) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let target = fingerprint(&key);
    let peer = lillux::crypto::generate_signing_key();
    apply_grant(
        &fx,
        grant_arguments(
            &peer,
            &["ryeos.execute.service.objects/get"],
            "remote_principal",
            false,
        ),
    );
    fx.drop_request(&revoke_request(&fx, &target, "key compromised"));
    assert_eq!(fx.run().applied.len(), 1);
    let file = authorized_keys_dir(fx.path()).join(format!("{target}.toml"));
    assert!(!file.exists());
    // Break the withdrawal, the last entry.
    let mut stored: Vec<String> = std::fs::read_to_string(log_path(&fx))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let last = stored.len() - 1;
    let mut entry: Value = serde_json::from_str(&stored[last]).unwrap();
    assert_eq!(entry["envelope"]["kind"], "grant_withdraw");
    entry["envelope"]["prev"] = json!("0".repeat(64));
    stored[last] = serde_json::to_string(&entry).unwrap();
    std::fs::write(log_path(&fx), format!("{}\n", stored.join("\n"))).unwrap();
    let arguments = repair_arguments(&fx);
    fx.drop_request(&fx.sign(fx.body("node.authority-log.repair", arguments)));
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    assert!(!file.exists(), "a dropped withdrawal brings no grant back");
    let examined =
        ryeos_node_runtime::authority_log::examine::examine(fx.path(), fx.node.verifying_key())
            .unwrap();
    assert_eq!(examined.code(), "authority_log_sound");
}

/// The repair this request makes, written as a crash before its receipt
/// leaves it: the entry and, when `cut` is set, the old head and the marker
/// a crash between the log's rename and the head's leaves. The request is
/// then dropped again and run: it returns the entry it made and truncates
/// nothing.
fn rerun_converges(cut: bool) {
    let fx = fixture();
    broken_log(&fx);
    let dir = ryeos_node_runtime::authority_log::authority_log_dir(fx.path());
    let old_head = std::fs::read(dir.join("head.json")).unwrap();
    let arguments = repair_arguments(&fx);
    let request = fx.sign(fx.body("node.authority-log.repair", arguments.clone()));
    let digest = request.digest().unwrap();
    let made = ryeos_node_runtime::authority_log::repair::repair(
        fx.path(),
        fx.node.signing_key(),
        &serde_json::from_value(arguments).unwrap(),
        ryeos_node_runtime::grant_body::test_identity(),
        &format!("fp:{}", fingerprint(&fx.operator)),
        &fx.grant_digest_of(&fx.operator),
        json!({"request_digest": digest}),
        lillux::time::unix_secs_now(),
    )
    .unwrap();
    assert_eq!(
        made.kind,
        ryeos_node_runtime::authority_log::repair::REPAIR_KIND
    );
    let log = std::fs::read(log_path(&fx)).unwrap();
    let head = std::fs::read(dir.join("head.json")).unwrap();
    if cut {
        let marker = json!({
            "log_digest": lillux::cas::sha256_hex(&log),
            "head": serde_json::from_slice::<Value>(&head).unwrap(),
        });
        std::fs::write(
            dir.join("repair.json"),
            serde_json::to_vec(&marker).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join("head.json"), &old_head).unwrap();
    }
    fx.drop_request(&request);
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    assert_eq!(
        std::fs::read(log_path(&fx)).unwrap(),
        log,
        "the rerun truncates nothing"
    );
    assert_eq!(std::fs::read(dir.join("head.json")).unwrap(), head);
    assert!(!dir.join("repair.json").exists());
}

#[test]
fn a_rerun_of_a_repair_its_receipt_missed_returns_what_it_made() {
    rerun_converges(false);
}

#[test]
fn a_rerun_after_a_crash_cut_before_the_head_returns_what_it_made() {
    rerun_converges(true);
}
