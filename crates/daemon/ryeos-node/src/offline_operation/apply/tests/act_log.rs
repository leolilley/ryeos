//! A stopped-node grant issue writes its grant through the act applier: one
//! authority log entry per applied act, none for a refused one.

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
    arguments["lifetime_secs"] = json!(2_592_000 + 1);
    let report = apply_grant(&fx, arguments);
    assert!(grant_failed(&report), "{:?}", report.stopped);
    assert_eq!(log_entries(&fx).len(), before);
}
