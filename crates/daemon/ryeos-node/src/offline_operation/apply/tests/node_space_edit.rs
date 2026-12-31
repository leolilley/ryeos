//! A node-space role file edited by hand on a stopped node: the start
//! refuses it unless a holder of the role-change scope signed it against
//! the log head the node stands at, and takes a signed one as one logged
//! act.

use std::path::PathBuf;

use super::*;
use crate::offline_operation::node_space_edit::{NODE_ROLES_DIR, ROLE_CHANGE_KIND, line};
use ryeos_node_runtime::authority_log::AuthorityLog;
use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};

const ROLE: &str = "capabilities:\n  - name: ryeos.execute.service.trust/list\n    scope: any\nexpiry_required: true\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n";
const WIDER: &str = "capabilities:\n  - name: ryeos.execute.service.trust/list\n    scope: any\n  - name: ryeos.execute.service.vault/list\n    scope: any\nexpiry_required: true\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n";
const SIGNED_AT: &str = "2026-12-22T00:00:00Z";

/// A fixture whose log has a head, and a key whose grant does not hold the
/// role-change scope.
fn fixture_with_head() -> (Fixture, Ed25519SigningKey) {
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
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    (fx, peer)
}

fn log(fx: &Fixture) -> AuthorityLog {
    AuthorityLog::open_read(fx.path(), fx.node.verifying_key()).unwrap()
}

fn head(fx: &Fixture) -> String {
    line::head_token(log(fx).head().unwrap())
}

fn role_path(fx: &Fixture, name: &str) -> PathBuf {
    fx.path().join(NODE_ROLES_DIR).join(format!("{name}.yaml"))
}

fn plant(fx: &Fixture, name: &str, text: &str) {
    let path = role_path(fx, name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn signed_edit(fx: &Fixture, body: &str, key: &Ed25519SigningKey) -> String {
    line::sign(body, key, &head(fx), SIGNED_AT)
}

fn settle(fx: &Fixture) -> Result<crate::offline_operation::StartSettle> {
    let lock = StateLock::acquire(&default_lock_path(fx.path())).unwrap();
    crate::offline_operation::settle_authority_acts(fx.path(), &lock)
}

fn refusal(error: &anyhow::Error) -> crate::offline_operation::node_space_edit::EditRefusal {
    crate::offline_operation::node_space_edit::EditRefusal::of(error)
        .unwrap_or_else(|| panic!("not an edit refusal: {error:#}"))
        .clone()
}

fn node_signed(fx: &Fixture, name: &str) -> bool {
    let text = std::fs::read_to_string(role_path(fx, name)).unwrap();
    lillux::signature::verified_leading_body(
        lillux::signature::envelope::LineDomain::Item,
        &text,
        "#",
        None,
        fx.node.verifying_key(),
        fx.node.fingerprint(),
    )
    .is_ok()
}

#[test]
fn a_clean_start_reads_the_logged_roles_and_passes() {
    let (fx, _) = fixture_with_head();
    assert!(
        settle(&fx).unwrap().edits.is_empty(),
        "no role files at all"
    );
    plant(&fx, "editors", &signed_edit(&fx, ROLE, &fx.operator));
    settle(&fx).unwrap();
    let before = log(&fx).entries().len();
    assert!(settle(&fx).unwrap().edits.is_empty());
    assert_eq!(log(&fx).entries().len(), before);
}

#[test]
fn the_head_records_the_role_file_an_edit_leaves() {
    let (fx, _) = fixture_with_head();
    plant(&fx, "editors", &signed_edit(&fx, ROLE, &fx.operator));
    settle(&fx).unwrap();
    let recorded = log(&fx).head().unwrap().body.node_roles.clone().unwrap();
    assert_eq!(
        recorded.get("editors.yaml").map(String::as_str),
        Some(lillux::cas::sha256_hex(&std::fs::read(role_path(&fx, "editors")).unwrap()).as_str())
    );
}

#[test]
fn an_older_node_signed_version_restored_after_a_later_edit_is_refused() {
    let (fx, _) = fixture_with_head();
    plant(&fx, "editors", &signed_edit(&fx, ROLE, &fx.operator));
    settle(&fx).unwrap();
    let first = std::fs::read(role_path(&fx, "editors")).unwrap();
    assert!(node_signed(&fx, "editors"));
    plant(&fx, "editors", &signed_edit(&fx, WIDER, &fx.operator));
    settle(&fx).unwrap();
    std::fs::write(role_path(&fx, "editors"), &first).unwrap();
    let error = settle(&fx).unwrap_err();
    assert_eq!(
        refusal(&error).code(),
        "node_space_role_not_logged",
        "{error:#}"
    );
    assert!(error.to_string().contains("editors.yaml"), "{error:#}");
}

#[test]
fn a_logged_role_file_that_was_deleted_is_refused() {
    let (fx, _) = fixture_with_head();
    plant(&fx, "editors", &signed_edit(&fx, ROLE, &fx.operator));
    settle(&fx).unwrap();
    std::fs::remove_file(role_path(&fx, "editors")).unwrap();
    let error = settle(&fx).unwrap_err();
    assert_eq!(
        refusal(&error).code(),
        "node_space_role_not_logged",
        "{error:#}"
    );
    assert!(error.to_string().contains("editors.yaml"), "{error:#}");
}

#[test]
fn a_node_signed_role_file_added_without_an_act_is_refused() {
    let (fx, _) = fixture_with_head();
    // Signed by this node's key, but no act put it there.
    plant(
        &fx,
        "editors",
        &lillux::signature::sign_content(ROLE, fx.node.signing_key(), "#", None),
    );
    let error = settle(&fx).unwrap_err();
    assert_eq!(
        refusal(&error).code(),
        "node_space_role_not_logged",
        "{error:#}"
    );
    std::fs::remove_file(role_path(&fx, "editors")).unwrap();
    // Signed by another node's key.
    let other = lillux::crypto::generate_signing_key();
    plant(
        &fx,
        "readers",
        &lillux::signature::sign_content(ROLE, &other, "#", None),
    );
    let error = settle(&fx).unwrap_err();
    assert_eq!(
        refusal(&error).code(),
        "node_space_role_not_logged",
        "{error:#}"
    );
    assert!(error.to_string().contains("readers.yaml"), "{error:#}");
}

#[test]
fn a_hand_edit_with_no_edit_line_refuses_the_start_naming_the_file() {
    let (fx, _) = fixture_with_head();
    plant(&fx, "editors", ROLE);
    let error = settle(&fx).unwrap_err();
    let refused = refusal(&error);
    assert_eq!(refused.code(), "node_space_role_not_logged");
    // A refusal of what the file says: the daemon stops its supervisor on it,
    // and the text a status shows begins with the code and names the cure.
    assert!(
        ryeos_node_runtime::startup_refusal::StartupRefused::find(&error).is_some(),
        "{error:#}"
    );
    assert!(
        error
            .to_string()
            .starts_with("node_space_role_not_logged: "),
        "{error:#}"
    );
    assert!(
        error.to_string().contains("ryeos node sign-edit"),
        "{error:#}"
    );
    assert!(
        error.to_string().contains(".ryeos/node/roles/editors.yaml"),
        "{error:#}"
    );
}

#[test]
fn an_edit_signed_by_a_key_without_the_role_change_scope_refuses_the_start() {
    let (fx, peer) = fixture_with_head();
    let text = signed_edit(&fx, ROLE, &peer);
    plant(&fx, "editors", &text);
    let before = log(&fx).entries().len();
    let error = settle(&fx).unwrap_err();
    assert_eq!(
        refusal(&error).code(),
        "node_space_edit_not_granted",
        "{error:#}"
    );
    assert!(error.to_string().contains("editors.yaml"), "{error:#}");
    assert!(
        error
            .to_string()
            .contains(crate::init::genesis::ROLE_CHANGE_SCOPE),
        "{error:#}"
    );
    assert_eq!(
        log(&fx).entries().len(),
        before,
        "a refused edit writes none"
    );
    assert_eq!(
        std::fs::read_to_string(role_path(&fx, "editors")).unwrap(),
        text
    );
}

#[test]
fn a_holders_edit_is_taken_as_one_logged_act_and_signed_by_the_node() {
    let (fx, _) = fixture_with_head();
    let pinned = head(&fx);
    plant(&fx, "editors", &signed_edit(&fx, ROLE, &fx.operator));
    let before = log(&fx).entries().len();
    let settled = settle(&fx).unwrap();
    assert_eq!(settled.edits.len(), 1);
    assert_eq!(
        settled.edits[0].file,
        Path::new(NODE_ROLES_DIR).join("editors.yaml")
    );
    assert_eq!(settled.edits[0].signer, fingerprint(&fx.operator));
    let entries = log(&fx).entries().to_vec();
    assert_eq!(entries.len(), before + 1, "exactly one entry for the edit");
    let last = entries.last().unwrap();
    assert_eq!(last.envelope.kind, ROLE_CHANGE_KIND);
    assert_eq!(last.envelope.seq, settled.edits[0].seq);
    let body = last.body.as_ref().unwrap();
    assert_eq!(body.act["role"], "editors");
    assert_eq!(body.act["edit"]["head"], pinned.as_str());
    assert_eq!(
        body.act["files"][0]["file"],
        ".ryeos/node/roles/editors.yaml"
    );
    assert!(node_signed(&fx, "editors"), "the node signs the taken edit");
    assert_eq!(
        body.after.as_deref(),
        Some(lillux::cas::sha256_hex(&std::fs::read(role_path(&fx, "editors")).unwrap()).as_str())
    );
    // The next start finds nothing to take.
    assert!(settle(&fx).unwrap().edits.is_empty());
    assert_eq!(log(&fx).entries().len(), before + 1);
}

#[test]
fn a_restored_edit_line_after_a_later_edit_of_the_same_role_is_refused_as_replayed() {
    let (fx, _) = fixture_with_head();
    let first = signed_edit(&fx, ROLE, &fx.operator);
    plant(&fx, "editors", &first);
    settle(&fx).unwrap();
    plant(&fx, "editors", &signed_edit(&fx, WIDER, &fx.operator));
    settle(&fx).unwrap();
    let before = log(&fx).entries().len();
    plant(&fx, "editors", &first);
    let error = settle(&fx).unwrap_err();
    assert_eq!(
        refusal(&error).code(),
        "node_space_edit_invalid",
        "{error:#}"
    );
    assert!(error.to_string().contains("stale or replayed"), "{error:#}");
    assert_eq!(log(&fx).entries().len(), before);
}

#[test]
fn an_edit_signed_before_an_unrelated_act_is_refused_as_stale() {
    let (fx, _) = fixture_with_head();
    plant(&fx, "editors", &signed_edit(&fx, ROLE, &fx.operator));
    let other = lillux::crypto::generate_signing_key();
    let report = apply_grant(
        &fx,
        grant_arguments(
            &other,
            &["ryeos.execute.service.objects/get"],
            "remote_principal",
            false,
        ),
    );
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    let error = settle(&fx).unwrap_err();
    assert_eq!(
        refusal(&error).code(),
        "node_space_edit_invalid",
        "{error:#}"
    );
}

#[test]
fn two_edits_signed_against_one_head_both_apply_in_path_order() {
    let (fx, _) = fixture_with_head();
    plant(&fx, "readers", &signed_edit(&fx, ROLE, &fx.operator));
    plant(&fx, "editors", &signed_edit(&fx, WIDER, &fx.operator));
    let before = log(&fx).entries().len();
    let settled = settle(&fx).unwrap();
    let files: Vec<_> = settled
        .edits
        .iter()
        .map(|edit| {
            edit.file
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(files, ["editors.yaml", "readers.yaml"]);
    assert_eq!(log(&fx).entries().len(), before + 2);
    assert!(node_signed(&fx, "editors") && node_signed(&fx, "readers"));
}

#[test]
fn a_head_that_does_not_verify_refuses_the_start_before_any_edit_is_judged() {
    let (fx, _) = fixture_with_head();
    let text = signed_edit(&fx, ROLE, &fx.operator);
    plant(&fx, "editors", &text);
    let head_file =
        ryeos_node_runtime::authority_log::authority_log_dir(fx.path()).join("head.json");
    let mut stored: Value = serde_json::from_slice(&std::fs::read(&head_file).unwrap()).unwrap();
    stored["body"]["time"] = json!(stored["body"]["time"].as_u64().unwrap() + 1);
    std::fs::write(&head_file, serde_json::to_vec(&stored).unwrap()).unwrap();
    let error = settle(&fx).unwrap_err();
    assert!(
        format!("{error:#}").contains("authority_log_head_unsigned"),
        "{error:#}"
    );
    assert_eq!(
        std::fs::read_to_string(role_path(&fx, "editors")).unwrap(),
        text,
        "nothing was taken"
    );
}

#[test]
fn an_edit_naming_no_head_is_refused() {
    let (fx, _) = fixture_with_head();
    plant(
        &fx,
        "editors",
        &line::sign(ROLE, &fx.operator, "none", SIGNED_AT),
    );
    let error = settle(&fx).unwrap_err();
    assert_eq!(
        refusal(&error).code(),
        "node_space_edit_invalid",
        "{error:#}"
    );
}

#[test]
fn an_edit_whose_body_changed_after_signing_is_refused() {
    let (fx, _) = fixture_with_head();
    let text = signed_edit(&fx, ROLE, &fx.operator);
    plant(&fx, "editors", &format!("{text}# one more line\n"));
    let error = settle(&fx).unwrap_err();
    assert_eq!(
        refusal(&error).code(),
        "node_space_edit_invalid",
        "{error:#}"
    );
}

#[test]
fn sign_edit_replaces_the_stale_node_line_and_the_next_start_takes_the_edit() {
    let (fx, _) = fixture_with_head();
    plant(&fx, "editors", &signed_edit(&fx, ROLE, &fx.operator));
    settle(&fx).unwrap();
    // The holder edits the body by hand; the node's line no longer verifies.
    let stale = std::fs::read_to_string(role_path(&fx, "editors")).unwrap();
    let (node_line, _) = stale.split_once('\n').unwrap();
    plant(&fx, "editors", &format!("{node_line}\n{WIDER}"));
    assert_eq!(
        refusal(&settle(&fx).unwrap_err()).code(),
        "node_space_role_not_logged"
    );
    let signed = crate::offline_operation::node_space_edit::sign_edit_file(
        fx.path(),
        &role_path(&fx, "editors"),
        &fx.operator,
        SIGNED_AT,
        false,
    )
    .unwrap();
    assert_eq!(signed.head, head(&fx));
    let text = std::fs::read_to_string(role_path(&fx, "editors")).unwrap();
    let (parsed, body) = line::split(&text).unwrap();
    assert_eq!(body, WIDER);
    assert_eq!(parsed.fingerprint, fingerprint(&fx.operator));
    assert_eq!(settle(&fx).unwrap().edits.len(), 1);
    assert!(node_signed(&fx, "editors"));
}

#[test]
fn sign_edit_refuses_a_file_outside_the_node_role_directory() {
    let (fx, _) = fixture_with_head();
    plant(&fx, "editors", ROLE);
    let outside = fx.path().join("editors.yaml");
    std::fs::write(&outside, ROLE).unwrap();
    assert!(
        crate::offline_operation::node_space_edit::sign_edit_file(
            fx.path(),
            &outside,
            &fx.operator,
            SIGNED_AT,
            false,
        )
        .is_err()
    );
}

/// The node-signed first version of `editors`, then a second accepted edit
/// over it, then the first version restored on the stopped node.
fn restore_an_older_node_signed_version(fx: &Fixture) {
    plant(fx, "editors", &signed_edit(fx, ROLE, &fx.operator));
    settle(fx).unwrap();
    let first = std::fs::read(role_path(fx, "editors")).unwrap();
    plant(fx, "editors", &signed_edit(fx, WIDER, &fx.operator));
    settle(fx).unwrap();
    std::fs::write(role_path(fx, "editors"), &first).unwrap();
}

#[test]
fn a_restored_role_is_not_blessed_by_an_offline_act_in_the_same_pass() {
    let (fx, _) = fixture_with_head();
    restore_an_older_node_signed_version(&fx);
    let other = lillux::crypto::generate_signing_key();
    let report = apply_grant(
        &fx,
        grant_arguments(
            &other,
            &["ryeos.execute.service.objects/get"],
            "remote_principal",
            false,
        ),
    );
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    let error = settle(&fx).unwrap_err();
    assert_eq!(
        refusal(&error).code(),
        "node_space_role_not_logged",
        "{error:#}"
    );
}

#[test]
fn a_restored_role_is_not_blessed_by_a_maintenance_checkpoint() {
    let (fx, _) = fixture_with_head();
    restore_an_older_node_signed_version(&fx);
    let before = log(&fx).head().unwrap().body.seq;
    {
        let lock = StateLock::acquire(&default_lock_path(fx.path())).unwrap();
        let report = ryeos_node_runtime::act_applier::Applier {
            authorized_keys_dir: None,
            app_root: fx.path(),
            held: &lock,
            node_key: fx.node.signing_key(),
            retention: Some(&ryeos_node_runtime::authority_log::trim::Retention {
                body_retention_secs: 1,
                envelope_retention_secs: 400 * 86_400,
                max_bytes: u64::MAX,
            }),
            now: lillux::time::unix_secs_now() + 3_600,
        }
        .checkpoint(&ryeos_node_runtime::grant_body::test_identity())
        .unwrap();
        assert!(report.bodies_removed > 0, "the trim signed a new head");
    }
    assert!(log(&fx).head().unwrap().body.time > 0);
    assert_eq!(log(&fx).head().unwrap().body.seq, before);
    let error = settle(&fx).unwrap_err();
    assert_eq!(
        refusal(&error).code(),
        "node_space_role_not_logged",
        "{error:#}"
    );
}

#[test]
fn a_restored_role_is_not_blessed_by_another_edit_taken_in_the_same_start() {
    let (fx, _) = fixture_with_head();
    restore_an_older_node_signed_version(&fx);
    let before = log(&fx).entries().len();
    plant(&fx, "readers", &signed_edit(&fx, ROLE, &fx.operator));
    let error = settle(&fx).unwrap_err();
    assert_eq!(
        refusal(&error).code(),
        "node_space_role_not_logged",
        "{error:#}"
    );
    assert!(error.to_string().contains("editors.yaml"), "{error:#}");
    assert_eq!(log(&fx).entries().len(), before, "no edit was taken");
}

#[test]
fn a_head_from_before_the_role_record_takes_the_disk_once_and_a_later_restore_is_refused() {
    let (fx, _) = fixture_with_head();
    // A role the node signed before it recorded roles in its head.
    let old = lillux::signature::sign_content(ROLE, fx.node.signing_key(), "#", None);
    plant(&fx, "editors", &old);
    let head_file =
        ryeos_node_runtime::authority_log::authority_log_dir(fx.path()).join("head.json");
    let mut body = log(&fx).head().unwrap().body.clone();
    body.node_roles = None;
    let unrecorded =
        ryeos_node_runtime::authority_log::SignedHead::sign(body, fx.node.signing_key()).unwrap();
    std::fs::write(&head_file, serde_json::to_vec(&unrecorded).unwrap()).unwrap();
    // The first open to write records the node-signed files on disk.
    assert!(settle(&fx).unwrap().edits.is_empty());
    let recorded = log(&fx).head().unwrap().body.node_roles.clone().unwrap();
    assert!(recorded.contains_key("editors.yaml"), "{recorded:?}");
    // A later edit, then the pre-upgrade version restored.
    plant(&fx, "editors", &signed_edit(&fx, WIDER, &fx.operator));
    settle(&fx).unwrap();
    plant(&fx, "editors", &old);
    let error = settle(&fx).unwrap_err();
    assert_eq!(
        refusal(&error).code(),
        "node_space_role_not_logged",
        "{error:#}"
    );
}

#[cfg(unix)]
#[test]
fn a_role_file_that_is_a_link_or_not_a_file_refuses_the_start_and_one_that_cannot_be_read_does_not()
{
    use ryeos_node_runtime::startup_refusal::StartupRefused;
    use std::os::unix::fs::PermissionsExt;

    // A link where a role file should be is a fact about the file.
    let (fx, _) = fixture_with_head();
    let target = fx.path().join("elsewhere.yaml");
    std::fs::write(&target, ROLE).unwrap();
    std::fs::create_dir_all(role_path(&fx, "linked").parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, role_path(&fx, "linked")).unwrap();
    let error = settle(&fx).unwrap_err();
    assert!(StartupRefused::find(&error).is_some(), "{error:#}");
    assert!(error.to_string().contains("symbolic link"), "{error:#}");

    // So is a directory with a role file's name.
    let (fx, _) = fixture_with_head();
    std::fs::create_dir_all(role_path(&fx, "folder")).unwrap();
    let error = settle(&fx).unwrap_err();
    assert!(StartupRefused::find(&error).is_some(), "{error:#}");
    assert!(
        error.to_string().contains("not a regular file"),
        "{error:#}"
    );

    // A file that cannot be opened is not: the next start may read it, so the
    // failure stays plain and the supervisor retries it. (Skipped where the
    // process can read a file with no permissions, as root can.)
    let (fx, _) = fixture_with_head();
    plant(&fx, "locked", ROLE);
    let path = role_path(&fx, "locked");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&path).is_err() {
        let error = settle(&fx).unwrap_err();
        assert!(StartupRefused::find(&error).is_none(), "{error:#}");
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

#[test]
fn every_edit_refusal_shows_text_that_begins_with_its_code_through_any_context() {
    use crate::offline_operation::node_space_edit::EditRefusal;
    use ryeos_node_runtime::startup_refusal::StartupRefused;
    let refusals = [
        EditRefusal::NotLogged {
            files: vec!["a.yaml".to_owned()],
        },
        EditRefusal::Invalid {
            file: "a.yaml".to_owned(),
            reason: "why".to_owned(),
        },
        EditRefusal::NotGranted {
            file: "a.yaml".to_owned(),
            capability: "cap".to_owned(),
            detail: "who".to_owned(),
        },
        EditRefusal::PolicyNotLogged {
            files: vec!["p.yaml".to_owned()],
        },
    ];
    for refusal in refusals {
        let code = refusal.code();
        let error = crate::offline_operation::node_space_edit::refused(refusal)
            .context("settle authority acts")
            .context("start");
        let shown = StartupRefused::shown(&error);
        assert!(shown.starts_with(code), "{shown}");
    }
}
