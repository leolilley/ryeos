//! Stopped-node grant issues and withdrawals write through the act applier:
//! one authority log entry per applied act, none for a refused one or for a
//! withdrawal a rerun finds already done.

use super::*;

fn log_entries(fx: &Fixture) -> Vec<ryeos_node_runtime::authority_log::Entry> {
    ryeos_node_runtime::authority_log::AuthorityLog::open_read(fx.path(), fx.node.verifying_key())
        .unwrap()
        .entries()
        .to_vec()
}

#[test]
fn an_offline_grant_issue_writes_one_log_entry_naming_its_grant_file() {
    let fx = fixture();
    let before = log_entries(&fx).len();
    let peer = lillux::crypto::generate_signing_key();
    let report = apply_grant(
        &fx,
        grant_arguments(
            &peer,
            &["ryeos.execute.service.objects/get"],
            "remote_principal",
            false,
        ),
    );
    assert_eq!(report.applied.len(), 1, "{:?}", report.refused);
    let entries = log_entries(&fx);
    assert_eq!(entries.len(), before + 1, "exactly one entry for the act");
    let last = entries.last().unwrap();
    assert_eq!(last.envelope.kind, "grant_issue");
    let body = last.body.as_ref().unwrap();
    let file = authorized_keys_dir(fx.path()).join(format!("{}.toml", fingerprint(&peer)));
    assert_eq!(
        body.after.as_deref(),
        Some(lillux::cas::sha256_hex(&std::fs::read(&file).unwrap()).as_str())
    );
    assert_eq!(body.before, None, "a new grant replaces nothing");
    assert_eq!(body.act["key"], format!("fp:{}", fingerprint(&peer)));
}

#[test]
fn a_refused_offline_grant_issue_writes_no_log_entry() {
    let fx = fixture();
    let before = log_entries(&fx).len();
    let peer = lillux::crypto::generate_signing_key();
    let mut arguments = grant_arguments(
        &peer,
        &["ryeos.execute.service.objects/get"],
        "remote_principal",
        false,
    );
    arguments["lifetime_secs"] = json!(0);
    let report = apply_grant(&fx, arguments);
    assert!(grant_failed(&report), "{:?}", report.stopped);
    assert_eq!(log_entries(&fx).len(), before);
}

#[test]
fn an_offline_revocation_writes_one_withdrawal_entry_and_its_rerun_none() {
    let fx = fixture();
    let (key, digest) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let target = fingerprint(&key);
    let before = log_entries(&fx).len();
    fx.drop_request(&revoke_request(&fx, &target, "key compromised"));
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    let entries = log_entries(&fx);
    assert_eq!(
        entries.len(),
        before + 1,
        "exactly one entry for the withdrawal"
    );
    let last = entries.last().unwrap();
    assert_eq!(last.envelope.kind, "grant_withdraw");
    let body = last.body.as_ref().unwrap();
    assert_eq!(body.before.as_deref(), Some(digest.as_str()));
    assert_eq!(body.after, None, "the grant file is gone");
    assert_eq!(body.act["key"], format!("fp:{target}"));
    let files = body.act["files"].as_array().unwrap();
    assert_eq!(
        files.len(),
        3,
        "the tombstone, the key's revocation index entry, then the grant's removal"
    );
    let index = ryeos_node_runtime::grant_revocation::key_index_dir(
        &ryeos_node_runtime::grant_revocation::revocations_dir(&authorized_keys_dir(fx.path())),
    )
    .join(format!("{target}.toml"));
    let index = index.strip_prefix(fx.path()).unwrap();
    assert_eq!(files[1]["file"], index.to_string_lossy().as_ref());
    let grant = authorized_keys_dir(fx.path()).join(format!("{target}.toml"));
    let grant = grant.strip_prefix(fx.path()).unwrap();
    assert_eq!(files[2]["file"], grant.to_string_lossy().as_ref());
    assert!(!fx.path().join(grant).exists());

    fx.drop_request(&revoke_request(&fx, &target, "asked again"));
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    assert_eq!(
        log_entries(&fx).len(),
        before + 1,
        "a rerun that finds the withdrawal done writes nothing"
    );
}

#[test]
fn an_offline_authorization_reset_writes_one_entry_for_the_whole_namespace() {
    let fx = fixture();
    fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let directory = authorized_keys_dir(fx.path());
    let before_tree = ryeos_node_runtime::act_applier::tree_digest(&directory).unwrap();
    let before = log_entries(&fx).len();
    fx.drop_request(&reset_request(&fx));
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    let entries = log_entries(&fx);
    assert_eq!(entries.len(), before + 1, "exactly one entry for the reset");
    let last = entries.last().unwrap();
    assert_eq!(last.envelope.kind, "authorization_reset");
    let body = last.body.as_ref().unwrap();
    assert_eq!(body.before, before_tree);
    assert_eq!(
        body.after,
        ryeos_node_runtime::act_applier::tree_digest(&directory).unwrap()
    );
    assert_eq!(body.act["files"][0]["change"], "tree");
}

#[test]
fn an_offline_pass_finishes_an_act_a_crash_left_before_applying_any() {
    let fx = fixture();
    let (key, _) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let target = fingerprint(&key);
    let grant = authorized_keys_dir(fx.path()).join(format!("{target}.toml"));
    let bytes = std::fs::read(&grant).unwrap();
    fx.drop_request(&revoke_request(&fx, &target, "key compromised"));
    assert_eq!(fx.run().applied.len(), 1);
    let seq = log_entries(&fx).last().unwrap().envelope.seq;
    // As if the crash came after the tombstone and before the grant's
    // removal: the grant is back and its removal is still staged.
    std::fs::write(&grant, &bytes).unwrap();
    let staging = ryeos_node_runtime::authority_log::authority_log_dir(fx.path())
        .join("pending")
        .join(seq.to_string());
    std::fs::create_dir_all(&staging).unwrap();
    // The grant's removal is the act's third write (after the tombstone and
    // the key's index entry).
    std::fs::write(staging.join("2"), b"").unwrap();
    let report = fx.run();
    assert!(report.skipped.is_none(), "{:?}", report.skipped);
    assert!(!grant.exists(), "the staged removal was finished");
    assert!(!staging.exists());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains(&format!("authority act {seq}"))),
        "{:?}",
        report.problems
    );
}

fn head_window(fx: &Fixture) -> u64 {
    ryeos_node_runtime::authority_log::AuthorityLog::open_read(fx.path(), fx.node.verifying_key())
        .unwrap()
        .head()
        .expect("a signed head")
        .body
        .envelope_window_secs
}

#[test]
fn an_offline_revocation_applies_on_a_node_whose_policy_does_not_load() {
    let fx = fixture();
    let peer = lillux::crypto::generate_signing_key();
    let report = apply_grant(
        &fx,
        grant_arguments(
            &peer,
            &["ryeos.execute.service.objects/get"],
            "remote_principal",
            false,
        ),
    );
    assert_eq!(report.applied.len(), 1, "{:?}", report.refused);
    let window = head_window(&fx);
    let before = log_entries(&fx).len();
    // The policy generation is damaged: its authority log member is gone.
    let policies = ryeos_node_runtime::node_policy::generation::policy_directory(fx.path());
    std::fs::write(policies.join("authority_log.yaml"), b"damaged").unwrap();
    let target = fingerprint(&peer);
    fx.drop_request(&fx.sign(fx.body(
        "node.authorization.revoke",
        json!({ "fingerprint": target, "reason": "key compromised" }),
    )));
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    assert_eq!(log_entries(&fx).len(), before + 1);
    assert_eq!(
        head_window(&fx),
        window,
        "the entry carries the head's window"
    );
}

#[test]
fn the_daemons_start_settles_a_revocation_a_crash_left_staged() {
    let fx = fixture();
    let (key, _) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let target = fingerprint(&key);
    let grant = authorized_keys_dir(fx.path()).join(format!("{target}.toml"));
    let bytes = std::fs::read(&grant).unwrap();
    fx.drop_request(&revoke_request(&fx, &target, "key compromised"));
    assert_eq!(fx.run().applied.len(), 1);
    let seq = log_entries(&fx).last().unwrap().envelope.seq;
    std::fs::write(&grant, &bytes).unwrap();
    let staging = ryeos_node_runtime::authority_log::authority_log_dir(fx.path())
        .join("pending")
        .join(seq.to_string());
    std::fs::create_dir_all(&staging).unwrap();
    // The grant's removal is the act's third write (after the tombstone and
    // the key's index entry).
    std::fs::write(staging.join("2"), b"").unwrap();
    // What the daemon runs under its state lock before it serves.
    let lock = StateLock::acquire(&default_lock_path(fx.path())).unwrap();
    let settled = crate::offline_operation::settle_authority_acts(fx.path(), &lock).unwrap();
    assert_eq!(settled.acts.finished, vec![seq]);
    assert!(
        !grant.exists(),
        "the revoked grant is gone before the first request"
    );
}
